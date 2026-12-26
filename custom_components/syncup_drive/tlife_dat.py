"""T-Life device-attestation (DAT) self-provisioning — phone-free, no Frida.

Reverse-engineered from ``com.tmobile.asdk`` (``popsigning.DHKeyPairHelper`` /
``popsigning.CryptoUtils`` / ``datsdk`` ``GetDatFromNetworkTask`` +
``InitDeviceDetailsTask``) using an *unpacked* copy of the SDK, and **proven live**
against ``brass.account.t-mobile.com`` (``initRegistration`` + ``dat/v2/token`` both
HTTP 200, yielding a DAT whose ``cnf``/``device.cnf`` equals the HA-generated RSA
public key). See ``docs/TLIFE_SELFPROVISION_HANDOFF.md``.

The device credential (DAT, ``aud=TWorldDAT``, ``token_type=dat``, 8-day TTL) is
``cnf``-bound to a locally generated RSA key, so Home Assistant can mint its own
device key end-to-end with no phone.

Flow::

    1. generate RSA-2048 PoP key + DH (MODP group 14, g=2) key
    2. POST dat/v2/initRegistration {Device_PK = DH public (NODE_JS_COMPATIBLE)}
         -> {DAT_PK}  (server's *ephemeral* DH public, fresh per call)
    3. shared = KeyAgreement("DH")(our DH private, DAT_PK)   # 256 bytes, left-padded
       aes_key = shared[0:32]   iv = shared[32:48]            # NO hashing / KDF
    4. Device_Attributes = base64( AES-256-CBC/PKCS7( UTF-8(
            {"Pop_Signing_Key": <RSA public PEM>} ) ) )
    5. POST dat/v2/token {Device_Attributes, Device_PK, device, deviceDetails,
         iam:{client_id}, trans_id}  (SAME trans_id + Device_PK as step 2)
         -> {"Device_Details": <DAT JWT>, "status": 200}

Byte-exactness notes (vs. the Android SDK): ``Device_PK``/``DAT_PK`` are
``base64(NO_WRAP)`` of the *minimal even-length-hex* big-endian bytes of the DH
public value ``Y`` (not DER, not fixed 256-byte padding); ``DAT_PK`` is parsed
unsigned (via hex). The AES key and IV are sliced from one DH shared secret
left-padded to the 256-byte modulus length (Python ``cryptography`` and Android
BouncyCastle both pad, so the slices line up). Cipher is ``AES/CBC`` with PKCS7
padding over UTF-8 JSON; ciphertext is ``base64(NO_WRAP)``.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import time
import uuid
import warnings
from dataclasses import dataclass
from typing import Any

try:  # pragma: no cover - import guard mirrors pop.py
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dh, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7
except ImportError:  # pragma: no cover
    serialization = None  # type: ignore[assignment]
    dh = None  # type: ignore[assignment]
    rsa = None  # type: ignore[assignment]
    Cipher = algorithms = modes = None  # type: ignore[assignment]
    PKCS7 = None  # type: ignore[assignment]

# The SyncUP protocol mandates classic finite-field Diffie-Hellman (MODP group 14),
# so ``cryptography``'s FFDH-deprecation notice is expected and unactionable here.
# Silence just that one message so it does not spam the Home Assistant log.
try:  # pragma: no cover
    from cryptography.utils import CryptographyDeprecationWarning

    warnings.filterwarnings(
        "ignore",
        message="Diffie-Hellman over finite fields",
        category=CryptographyDeprecationWarning,
    )
except Exception:  # pragma: no cover - never let a warning filter break import
    pass

try:  # aiohttp only needed for the live coroutine
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None  # type: ignore[assignment]

# --- Protocol constants ----------------------------------------------------------

# T-Life OAuth client id used in the DAT ``iam`` block (observed on the wire for
# com.tmobile.tuesdays; the standalone drive app uses "SyncUPDrive").
DEFAULT_CLIENT_ID: str = "TWorld"
DEFAULT_ALGORITHM: str = "AES-256-CBC"

# Diffie-Hellman MODP Group 14 (RFC 3526, 2048-bit), g=2 — matches
# ``CryptoUtils.getMODP_GROUP14_P()`` / ``getMODP_GROUP14_G()`` exactly.
MODP_GROUP14_P: int = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
MODP_GROUP14_G: int = 2

# Default (forge-able) device metadata. Mirrors the shape proven accepted on the
# wire; carries no account identity. Callers may override any field.
DEFAULT_DEVICE_META: dict[str, Any] = {
    "model": "Pixel 7",
    "os": "Android",
    "osVersion": "17",
    "appPackageId": "com.tmobile.tuesdays",
    "appVersion": "12.6.1",
    "appBuild": "12.6.1",
    "sdkVersion": "11.21.5",
    "asdkVersion": "11.21.5",
    "sdkName": "asdk",
    "deviceName": "panther",
    "make": "Google",
    "manufacturer": "Google",
    "deviceOem": "Google",
    "deviceModel": "Pixel 7",
    "deviceOs": "Android",
    "deviceOsVersion": "37",
    "network": "Wifi",
    "type": "Mobile",
    "lang": "en",
    "language": "en",
    "deviceLanguage": "en",
    "devicePermissionPush": "no",
    "devicePermissionLocation": "no",
    "devicePermissionBio": "no",
    "fcmId": "",
}

APP_VERSION = "12.6.1"
APP_BUILD = "164849"
ASDK_VERSION = "11.21.5"
BUNDLE_ID = "com.tmobile.tuesdays"


class DatProvisionError(Exception):
    """Raised when DAT self-provisioning fails."""


def _require_crypto() -> None:
    if serialization is None or dh is None or rsa is None or Cipher is None:
        raise DatProvisionError(
            "DAT self-provisioning requires the 'cryptography' package"
        )


# --- Low-level encoding helpers --------------------------------------------------


def _b64nw(data: bytes) -> str:
    """Standard base64, no newlines, with padding (Android ``Base64.NO_WRAP``)."""
    return base64.b64encode(data).decode("ascii")


def node_js_encode_dh_public(y: int) -> str:
    """Encode a DH public value ``Y`` the way the SDK's ``NODE_JS_COMPATIBLE`` does.

    ``base64(NO_WRAP)`` of the big-endian bytes of ``Y`` rendered as *minimal*
    even-length hex (one leading ``0`` nibble only when the hex length is odd) —
    not DER, not padded to the full 256-byte modulus size.
    """
    h = format(y, "x")
    if len(h) % 2:
        h = "0" + h
    return _b64nw(bytes.fromhex(h))


def node_js_decode_dh_public(value: str) -> int:
    """Decode a ``NODE_JS_COMPATIBLE`` DH public string back to the integer ``Y``.

    Parsed **unsigned** via hex (matching the SDK), so a high bit in the first
    byte is never misread as a negative BigInteger.
    """
    raw = base64.b64decode(value + "=" * (-len(value) % 4))
    return int(binascii.hexlify(raw), 16) if raw else 0


def _dh_parameters() -> Any:
    _require_crypto()
    return dh.DHParameterNumbers(MODP_GROUP14_P, MODP_GROUP14_G).parameters()


def pop_public_pem(rsa_private_key: Any) -> str:
    """Return the RSA PoP public key as SDK-framed PEM (``CryptoUtils.puKToPem``).

    X.509 SubjectPublicKeyInfo, 64-char base64 lines joined by ``\\n``, BEGIN/END
    PUBLIC KEY, with **no** trailing newline after the footer — the exact string the
    SDK embeds as ``Pop_Signing_Key`` and the server echoes into the DAT ``cnf``.
    """
    _require_crypto()
    pem = (
        rsa_private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return pem.rstrip("\n")


def derive_key_iv(dh_private_key: Any, dat_pk_b64: str) -> tuple[bytes, bytes]:
    """Derive the AES-256 key and IV from the DH shared secret.

    ``aes_key = shared[0:32]``, ``iv = shared[32:48]`` where ``shared`` is the raw
    ``KeyAgreement("DH")`` output left-padded to the 256-byte modulus length. There
    is no hashing/KDF. Raises if ``DAT_PK`` is not a valid group-14 public value.
    """
    _require_crypto()
    y = node_js_decode_dh_public(dat_pk_b64)
    if not 1 < y < MODP_GROUP14_P - 1:
        raise DatProvisionError("DAT_PK is not a valid MODP group-14 public value")
    peer = dh.DHPublicNumbers(
        y, dh.DHParameterNumbers(MODP_GROUP14_P, MODP_GROUP14_G)
    ).public_key()
    shared = dh_private_key.exchange(peer)
    if len(shared) < 48:
        shared = shared.rjust(256, b"\x00")
    return shared[0:32], shared[32:48]


def build_device_attributes(aes_key: bytes, iv: bytes, pop_pem: str) -> str:
    """Encrypt ``{"Pop_Signing_Key": <pem>}`` → ``base64(AES-256-CBC/PKCS7(...))``.

    Compact JSON (no spaces), UTF-8, PKCS7(128) padding; ciphertext base64 no-wrap.
    """
    _require_crypto()
    plaintext = json.dumps(
        {"Pop_Signing_Key": pop_pem}, separators=(",", ":")
    ).encode("utf-8")
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return _b64nw(ciphertext)


def make_device_id() -> str:
    """Return a forge-able ``x-device-id``: base64 of ``urn:gsma:imei:<16 hex>``.

    The server treats this as an opaque device handle (it is echoed into the DAT's
    ``usn`` claim); no real IMEI/SIM is required.
    """
    return _b64nw(("urn:gsma:imei:" + os.urandom(8).hex()).encode("ascii"))


# --- Device key material ---------------------------------------------------------


@dataclass
class DeviceKeyMaterial:
    """The two locally generated keypairs backing a self-provisioned DAT.

    ``rsa_private`` is the PoP / ``cnf`` key (also used by :class:`.pop.PopSigner`);
    ``dh_private`` is the ephemeral-group DH key whose public value is ``Device_PK``.
    Both are plain ``cryptography`` private-key objects.
    """

    rsa_private: Any
    dh_private: Any

    @classmethod
    def generate(cls) -> DeviceKeyMaterial:
        """Generate a fresh RSA-2048 PoP key and a MODP group-14 DH key."""
        _require_crypto()
        return cls(
            rsa_private=rsa.generate_private_key(public_exponent=65537, key_size=2048),
            dh_private=_dh_parameters().generate_private_key(),
        )

    @classmethod
    def from_pems(cls, rsa_pem: str | bytes, dh_pem: str | bytes) -> DeviceKeyMaterial:
        """Load both keys from PEM (PKCS#8) material."""
        _require_crypto()
        if isinstance(rsa_pem, str):
            rsa_pem = rsa_pem.encode("utf-8")
        if isinstance(dh_pem, str):
            dh_pem = dh_pem.encode("utf-8")
        try:
            rsa_key = serialization.load_pem_private_key(rsa_pem, password=None)
            dh_key = serialization.load_pem_private_key(dh_pem, password=None)
        except Exception as err:
            raise DatProvisionError(f"Could not load device key material: {err}") from err
        return cls(rsa_private=rsa_key, dh_private=dh_key)

    def to_pems(self) -> tuple[str, str]:
        """Serialise ``(rsa_pem, dh_pem)`` as unencrypted PKCS#8 PEM text."""
        _require_crypto()

        def _pem(key: Any) -> str:
            return key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("ascii")

        return _pem(self.rsa_private), _pem(self.dh_private)

    @property
    def rsa_private_pem(self) -> str:
        """The PoP RSA private key as PEM (feed to :meth:`.pop.PopSigner.from_pem`)."""
        return self.to_pems()[0]

    @property
    def pop_public_pem(self) -> str:
        """The RSA public key PEM embedded as ``Pop_Signing_Key`` / echoed as ``cnf``."""
        return pop_public_pem(self.rsa_private)

    @property
    def device_pk(self) -> str:
        """The ``Device_PK`` registration value (DH public, NODE_JS_COMPATIBLE)."""
        return node_js_encode_dh_public(self.dh_private.public_key().public_numbers().y)


# --- Request body / header builders ----------------------------------------------


def _device_block(device_id_b64: str, device_meta: dict[str, Any] | None) -> dict[str, Any]:
    block = dict(DEFAULT_DEVICE_META)
    if device_meta:
        block.update(device_meta)
    block["deviceId"] = device_id_b64
    return block


def dat_headers(device_id_b64: str, *, trans_id: str) -> dict[str, str]:
    """The T-Life app-shell headers observed on the DAT v2 calls (all forge-able)."""
    return {
        "accept-language": "en",
        "asdkreqid": DEFAULT_CLIENT_ID,
        "channel-id": DEFAULT_CLIENT_ID,
        "trans-id": trans_id,
        "accept": "application/json; charset=utf-8",
        "x-device-id": device_id_b64,
        "activity-id": str(uuid.uuid4()),
        "interaction-id": str(uuid.uuid4()),
        "timestamp": str(int(time.time())),
        "bundle-id": BUNDLE_ID,
        "app-mode": "foreground",
        "app-main-cycle-id": str(uuid.uuid4()),
        "app-child-cycle-id": str(uuid.uuid4()),
        "asdkenv": "production",
        "device-oem": "Google",
        "device-model": "Pixel 7",
        "device-os": "android",
        "device-os-version": "17",
        "device-language": "en",
        "app-version": APP_VERSION,
        "app-build": APP_BUILD,
        "user-agent": (
            f"T-Life/{APP_VERSION} ({BUNDLE_ID}; android 17) ASDK/{ASDK_VERSION}-12363"
        ),
        "device-network": "Wifi",
        "asdk-version": ASDK_VERSION,
        "device-push-permission": "false",
        "device-bio-permission": "false",
        "device-camera-permission": "false",
        "device-location-permission": "false",
        "content-type": "application/json; charset=utf-8",
    }


def build_init_body(
    device_pk: str,
    *,
    trans_id: str,
    device_id_b64: str,
    client_id: str = DEFAULT_CLIENT_ID,
    device_meta: dict[str, Any] | None = None,
    algorithm: str = DEFAULT_ALGORITHM,
) -> dict[str, Any]:
    """Assemble the ``dat/v2/initRegistration`` JSON body."""
    return {
        "Device_PK": device_pk,
        "Algorithm": algorithm,
        "trans_id": trans_id,
        "iam": {"client_id": client_id},
        "device": _device_block(device_id_b64, device_meta),
    }


def build_token_body(
    device_attributes: str,
    device_pk: str,
    *,
    trans_id: str,
    device_id_b64: str,
    client_id: str = DEFAULT_CLIENT_ID,
    device_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the ``dat/v2/token`` JSON body (same ``trans_id``/``Device_PK``)."""
    block = _device_block(device_id_b64, device_meta)
    return {
        "Device_Attributes": device_attributes,
        "Device_PK": device_pk,
        "device": block,
        "deviceDetails": {
            "deviceName": block.get("deviceName", "panther"),
            "deviceOSVersion": block.get("deviceOsVersion", "37"),
            "manufacturer": block.get("manufacturer", "Google"),
            "model": block.get("model", "Pixel 7"),
            "os": block.get("os", "Android"),
            "osVersion": block.get("osVersion", "17"),
        },
        "iam": {"client_id": client_id},
        "trans_id": trans_id,
    }


# --- Live self-provisioning ------------------------------------------------------


@dataclass
class SelfProvisionResult:
    """Outcome of a successful DAT self-provision."""

    dat: str
    device_id_b64: str
    dat_pk: str


async def _post_json(
    session: Any, url: str, body: dict[str, Any], headers: dict[str, str], timeout: float
) -> tuple[int, Any]:
    if aiohttp is None:  # pragma: no cover
        raise DatProvisionError("DAT self-provisioning requires aiohttp")
    try:
        async with session.post(
            url,
            json=body,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            return response.status, await response.json(content_type=None)
    except TimeoutError as err:
        raise DatProvisionError(f"Timed out calling {url}") from err
    except Exception as err:
        if aiohttp is not None and isinstance(err, aiohttp.ClientError):
            raise DatProvisionError(f"Network error calling {url}: {err}") from err
        raise DatProvisionError(f"Unexpected error calling {url}: {err}") from err


async def self_provision_dat(
    session: Any,
    dat_base_url: str,
    key_material: DeviceKeyMaterial,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    device_id_b64: str | None = None,
    device_meta: dict[str, Any] | None = None,
    timeout: float = 20.0,
    retries: int = 1,
) -> SelfProvisionResult:
    """Run the full ``initRegistration`` + ``dat/v2/token`` flow, returning the DAT.

    ``session`` is an ``aiohttp.ClientSession``. The DAT is bound (``cnf``) to
    ``key_material``'s RSA public key. A fresh ``trans_id`` + server DH keypair are
    used per attempt; on the rare leading-zero shared-secret mismatch the call is
    retried with a new registration (``retries`` additional attempts).
    """
    _require_crypto()
    base = dat_base_url.rstrip("/")
    device_id = device_id_b64 or make_device_id()
    device_pk = key_material.device_pk
    pop_pem = key_material.pop_public_pem

    last_err: str = ""
    for _ in range(max(1, retries + 1)):
        trans_id = str(uuid.uuid4())
        headers = dat_headers(device_id, trans_id=trans_id)

        init_status, init_body = await _post_json(
            session,
            f"{base}/dat/v2/initRegistration",
            build_init_body(
                device_pk,
                trans_id=trans_id,
                device_id_b64=device_id,
                client_id=client_id,
                device_meta=device_meta,
            ),
            headers,
            timeout,
        )
        if init_status != 200 or not isinstance(init_body, dict) or not init_body.get("DAT_PK"):
            last_err = f"initRegistration HTTP {init_status}: {_short(init_body)}"
            continue
        dat_pk = str(init_body["DAT_PK"])

        aes_key, iv = derive_key_iv(key_material.dh_private, dat_pk)
        device_attributes = build_device_attributes(aes_key, iv, pop_pem)

        token_status, token_body = await _post_json(
            session,
            f"{base}/dat/v2/token",
            build_token_body(
                device_attributes,
                device_pk,
                trans_id=trans_id,
                device_id_b64=device_id,
                client_id=client_id,
                device_meta=device_meta,
            ),
            dat_headers(device_id, trans_id=trans_id),
            timeout,
        )
        if token_status == 200 and isinstance(token_body, dict) and token_body.get("Device_Details"):
            return SelfProvisionResult(
                dat=str(token_body["Device_Details"]),
                device_id_b64=device_id,
                dat_pk=dat_pk,
            )
        last_err = f"dat/v2/token HTTP {token_status}: {_short(token_body)}"

    raise DatProvisionError(f"DAT self-provisioning failed: {last_err}")


def _short(body: Any) -> str:
    try:
        return json.dumps(body)[:200]
    except (TypeError, ValueError):
        return str(body)[:200]
