"""T-Life PoP (proof-of-possession) signing and DAT device-key registration.

Reverse-engineered from T-Life (``com.tmobile.tuesdays`` 12.6.1). The live API
(``t-life.t-mobile.com`` under ``syncup/v3/auth/*``) requires, on every request:

* a long-lived RS256 access token in the ``authorization`` header (duplicated in
  ``x-auth-originator``), plus an ``x-subscription-key`` gateway key, and
* a short-lived **per-request** PoP JWT in the ``x-authorization`` header, signed
  with an RSA device key that was registered via
  ``brass.account.t-mobile.com/dat/v2/initRegistration``.

The PoP JWT uses header ``{"typ": "JWT", "alg": "RS256", "hash": "Base64"}`` and
claims ``iat``, ``exp``, ``ehts``, ``edts`` where::

    ehts = ";".join(ordered field names that are signed)
    edts = base64url( sha256( "".join(value(f) for f in ehts_fields) ) )

The synthetic fields ``http-method`` (upper-case verb) and ``uri`` (request path
*including* the query string) are always the final two entries. All other entries
are request header names; their values must be byte-identical to what is sent on
the wire. This construction was validated by recomputing ``edts`` from a captured
request and matching the value inside the real signed token exactly.

Only the signing/registration primitives live here; wiring into the request path
is done by :mod:`.auth`. ``cryptography`` and ``PyJWT`` are runtime requirements
(both are bundled with Home Assistant).
"""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Any

try:  # pragma: no cover - exercised indirectly; import guard mirrors api/auth
    import jwt as _pyjwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:  # pragma: no cover
    _pyjwt = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    rsa = None  # type: ignore[assignment]

try:  # aiohttp only needed for the live registration coroutine
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None  # type: ignore[assignment]

# Default ``ehts`` field order as observed in T-Life 12.6.1 GET requests. The last
# two entries are synthetic. Callers may pass a different order to match the exact
# header set of a given request; the two synthetic fields are appended if absent.
DEFAULT_EHTS_FIELDS: tuple[str, ...] = (
    "Syncup-Product",
    "service-transaction-id",
    "activity-id",
    "Accept-Language",
    "app-version",
    "build-number",
    "device-oem",
    "device-model",
    "device-os",
    "device-os-version",
    "os-language",
    "timezone",
    "timestamp",
    "channel-id",
    "origin-application-id",
    "application-id",
    "app-name",
    "x-kyobi-participantkey",
    "interaction-id",
    "x-kyobi-appmode",
    "x-kyobi-deviceid",
    "X-Annotations",
    "x-api-call",
    "syncup_trace_id",
    "engagement-type",
    "authorization",
    "x-auth-originator",
    "session-id",
    "token-type-loa",
    "http-method",
    "uri",
)

# PoP tokens observed on the wire carry a ~125 second validity window.
DEFAULT_POP_TTL_SECONDS: int = 120

_SYNTHETIC_FIELDS = ("http-method", "uri")


class PopSigningError(Exception):
    """Raised when PoP signing or key handling fails."""


def _require_crypto() -> None:
    if _pyjwt is None or serialization is None or rsa is None:
        raise PopSigningError(
            "PoP signing requires the 'cryptography' and 'PyJWT' packages"
        )


def b64url(data: bytes) -> str:
    """Return unpadded base64url text for ``data``."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_edts(ehts_fields: list[str], values: dict[str, str]) -> str:
    """Compute the ``edts`` claim.

    ``values`` maps each field name (case-insensitively) to the exact string sent
    for it. Missing fields contribute an empty string, matching the app's behaviour
    for headers that are present-but-empty. The digest is over the concatenation of
    the values in ``ehts_fields`` order, with no separator.
    """
    lut = {k.lower(): v for k, v in values.items()}
    joined = "".join(lut.get(field.lower(), "") for field in ehts_fields)
    return b64url(hashlib.sha256(joined.encode("utf-8")).digest())


def rsa_public_modulus_b64(private_key: Any) -> str:
    """Return the ``Device_PK`` value: the raw RSA modulus, big-endian, base64.

    T-Life serialises the device public key as the bare 256-byte modulus of a
    2048-bit RSA key (public exponent is assumed to be 65537 server-side), base64
    with standard padding — not DER/PEM. Confirmed accepted by
    ``dat/v2/initRegistration``.
    """
    _require_crypto()
    numbers = private_key.public_key().public_numbers()
    size = (private_key.key_size + 7) // 8
    modulus = numbers.n.to_bytes(size, "big")
    return base64.b64encode(modulus).decode("ascii")


def generate_device_key(key_size: int = 2048) -> Any:
    """Generate a fresh RSA private key for device registration / PoP signing."""
    _require_crypto()
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def load_private_key(pem: str | bytes) -> Any:
    """Load an RSA private key from PEM bytes/text."""
    _require_crypto()
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except Exception as err:
        raise PopSigningError(f"Could not load RSA private key: {err}") from err


def private_key_to_pem(private_key: Any) -> str:
    """Serialise ``private_key`` to unencrypted PKCS#8 PEM text."""
    _require_crypto()
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


class PopSigner:
    """Mint T-Life ``x-authorization`` PoP tokens with a device RSA key."""

    def __init__(self, private_key: Any) -> None:
        """Wrap an already-loaded ``cryptography`` RSA private key."""
        _require_crypto()
        self._key = private_key

    @classmethod
    def from_pem(cls, pem: str | bytes) -> PopSigner:
        """Construct from PEM private-key material."""
        return cls(load_private_key(pem))

    @classmethod
    def generate(cls) -> PopSigner:
        """Construct with a freshly generated device key."""
        return cls(generate_device_key())

    @property
    def device_pk(self) -> str:
        """The ``Device_PK`` registration value for this key."""
        return rsa_public_modulus_b64(self._key)

    def private_pem(self) -> str:
        """Export the private key as PEM (for persisting in HA storage)."""
        return private_key_to_pem(self._key)

    def sign(
        self,
        method: str,
        uri: str,
        headers: dict[str, str],
        *,
        body: str = "",
        ehts_fields: list[str] | None = None,
        ttl: int = DEFAULT_POP_TTL_SECONDS,
        now: int | None = None,
    ) -> str:
        """Return the PoP JWT for a request.

        ``headers`` supplies the values for every non-synthetic ``ehts`` field; it
        must contain exactly the headers that will be sent (empty strings allowed).
        ``uri`` is the request path including any query string; ``method`` is the
        HTTP verb (upper-cased here). For requests with a body (POST/PUT) the
        ``ehts`` list includes a ``body`` entry whose value is the exact raw request
        body; pass it via ``body`` so the ``edts`` digest matches the server's.
        """
        fields = list(ehts_fields) if ehts_fields is not None else list(DEFAULT_EHTS_FIELDS)
        for synthetic in _SYNTHETIC_FIELDS:
            if synthetic not in fields:
                fields.append(synthetic)

        values: dict[str, str] = {k: v for k, v in headers.items()}
        values["http-method"] = method.upper()
        values["uri"] = uri
        values["body"] = body

        issued = int(now if now is not None else time.time())
        claims = {
            "edts": compute_edts(fields, values),
            "ehts": ";".join(fields),
            "iat": issued,
            "exp": issued + int(ttl),
        }
        return _pyjwt.encode(
            claims,
            self._key,
            algorithm="RS256",
            headers={"typ": "JWT", "hash": "Base64"},
        )


# --- DAT device-key registration ------------------------------------------------

# Default device metadata sent with a DAT registration. These are generic,
# forge-able attributes (no account identity); callers may override any of them.
DEFAULT_DEVICE_META: dict[str, Any] = {
    "model": "HomeAssistant",
    "os": "Linux",
    "osVersion": "1",
    "sdkName": "asdk",
    "make": "HomeAssistant",
    "network": "Wifi",
    "type": "Mobile",
    "lang": "en",
    "language": "en",
}


def build_registration_body(
    device_pk_b64: str,
    client_id: str,
    *,
    trans_id: str,
    device_id: str,
    device_meta: dict[str, Any] | None = None,
    algorithm: str = "AES-256-CBC",
) -> dict[str, Any]:
    """Assemble the ``dat/v2/initRegistration`` JSON body."""
    device = dict(DEFAULT_DEVICE_META)
    if device_meta:
        device.update(device_meta)
    device["deviceId"] = device_id
    device.setdefault("fcmId", "")
    return {
        "Device_PK": device_pk_b64,
        "Algorithm": algorithm,
        "trans_id": trans_id,
        "iam": {"client_id": client_id},
        "device": device,
    }


async def register_device_key(
    session: Any,
    dat_base_url: str,
    body: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout: float = 15.0,
) -> str:
    """Register a device public key and return the server ``DAT_PK``.

    ``session`` is an ``aiohttp.ClientSession``; ``body`` comes from
    :func:`build_registration_body`; ``headers`` must include the app/device
    metadata headers T-Life sends (``bundle-id``, ``app-version``, ``asdk-version``,
    ``device-*`` …). The endpoint is unauthenticated and requires no attestation.
    """
    if aiohttp is None:  # pragma: no cover
        raise PopSigningError("register_device_key requires aiohttp")
    url = dat_base_url.rstrip("/") + "/dat/v2/initRegistration"
    req_headers = {"content-type": "application/json; charset=utf-8", **headers}
    try:
        async with session.post(
            url,
            json=body,
            headers=req_headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise PopSigningError("Timed out registering device key") from err
    except Exception as err:
        if aiohttp is not None and isinstance(err, aiohttp.ClientError):
            raise PopSigningError(f"Network error during DAT registration: {err}") from err
        raise PopSigningError(f"Unexpected error during DAT registration: {err}") from err

    if status >= 400 or not isinstance(payload, dict) or "DAT_PK" not in payload:
        raise PopSigningError(
            f"DAT registration failed (HTTP {status}); response missing DAT_PK"
        )
    return str(payload["DAT_PK"])
