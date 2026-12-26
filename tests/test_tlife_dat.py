"""Tests for T-Life DAT self-provisioning crypto (tlife_dat.py).

Offline, deterministic. The DH/AES primitives are validated against a *fake brass
server* that performs the real server side of the exchange (its own MODP group-14
DH keypair, the KeyAgreement, and the AES-256-CBC decrypt of ``Device_Attributes``),
so a green run means the client reproduces the protocol the live backend accepts —
no network and no secrets involved. This mirrors the reverse-engineered
``com.tmobile.asdk`` behaviour proven live against ``brass.account.t-mobile.com``.
"""

from __future__ import annotations

import base64
import json as json_lib

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.padding import PKCS7

from custom_components.syncup_drive import tlife_dat as T

# RFC 3526 MODP Group 14 prime, as a literal, to cross-check the module constant.
_RFC3526_P = int(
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


def _b64(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def test_group14_matches_rfc3526():
    assert T.MODP_GROUP14_P == _RFC3526_P
    assert T.MODP_GROUP14_P.bit_length() == 2048
    assert T.MODP_GROUP14_G == 2


def test_node_js_encode_decode_roundtrip():
    for y in (2, 3, (1 << 2040) + 12345, _RFC3526_P - 2):
        enc = T.node_js_encode_dh_public(y)
        assert "\n" not in enc  # NO_WRAP
        assert T.node_js_decode_dh_public(enc) == y


def test_node_js_encode_is_even_length_hex_minimal_bytes():
    # Small value: one nibble -> left-padded to one byte (even hex).
    assert _b64(T.node_js_encode_dh_public(0x6)) == b"\x06"
    # A full 2048-bit value encodes to 256 bytes, no sign byte.
    km = T.DeviceKeyMaterial.generate()
    raw = _b64(km.device_pk)
    assert len(raw) in (255, 256)


def test_device_key_material_pem_roundtrip():
    km = T.DeviceKeyMaterial.generate()
    rsa_pem, dh_pem = km.to_pems()
    km2 = T.DeviceKeyMaterial.from_pems(rsa_pem, dh_pem)
    assert km2.device_pk == km.device_pk
    assert km2.pop_public_pem == km.pop_public_pem
    assert km2.rsa_private_pem == rsa_pem


def test_pop_public_pem_framing():
    km = T.DeviceKeyMaterial.generate()
    pem = km.pop_public_pem
    assert pem.startswith("-----BEGIN PUBLIC KEY-----\n")
    assert pem.endswith("-----END PUBLIC KEY-----")  # no trailing newline (SDK framing)
    assert not pem.endswith("\n")


def test_derive_key_iv_rejects_bad_dat_pk():
    km = T.DeviceKeyMaterial.generate()
    with pytest.raises(T.DatProvisionError):
        T.derive_key_iv(km.dh_private, T.node_js_encode_dh_public(1))


def test_full_dh_aes_matches_server_side():
    """Client key/IV == server key/IV, and the server can decrypt Device_Attributes."""
    km = T.DeviceKeyMaterial.generate()

    params = dh.DHParameterNumbers(T.MODP_GROUP14_P, T.MODP_GROUP14_G).parameters()
    server_priv = params.generate_private_key()
    dat_pk = T.node_js_encode_dh_public(server_priv.public_key().public_numbers().y)

    key, iv = T.derive_key_iv(km.dh_private, dat_pk)

    client_y = T.node_js_decode_dh_public(km.device_pk)
    client_pub = dh.DHPublicNumbers(
        client_y, dh.DHParameterNumbers(T.MODP_GROUP14_P, T.MODP_GROUP14_G)
    ).public_key()
    server_shared = server_priv.exchange(client_pub)
    if len(server_shared) < 48:
        server_shared = server_shared.rjust(256, b"\x00")
    assert server_shared[0:32] == key
    assert server_shared[32:48] == iv

    device_attributes = T.build_device_attributes(key, iv, km.pop_public_pem)
    ct = _b64(device_attributes)
    assert len(ct) % 16 == 0

    dec = Cipher(
        algorithms.AES(server_shared[0:32]), modes.CBC(server_shared[32:48])
    ).decryptor()
    unpad = PKCS7(128).unpadder()
    padded = dec.update(ct) + dec.finalize()
    plaintext = unpad.update(padded) + unpad.finalize()
    assert json_lib.loads(plaintext) == {"Pop_Signing_Key": km.pop_public_pem}


def test_body_and_header_builders_match_capture_shape():
    km = T.DeviceKeyMaterial.generate()
    init = T.build_init_body(km.device_pk, trans_id="t1", device_id_b64="dev")
    assert init["iam"] == {"client_id": "TWorld"}
    assert init["Algorithm"] == "AES-256-CBC"
    assert init["trans_id"] == "t1"
    assert init["device"]["deviceId"] == "dev"

    tok = T.build_token_body("ct", km.device_pk, trans_id="t1", device_id_b64="dev")
    assert set(tok) == {
        "Device_Attributes",
        "Device_PK",
        "device",
        "deviceDetails",
        "iam",
        "trans_id",
    }
    assert set(tok["deviceDetails"]) == {
        "deviceName",
        "deviceOSVersion",
        "manufacturer",
        "model",
        "os",
        "osVersion",
    }

    hdrs = T.dat_headers("dev", trans_id="t1")
    assert hdrs["channel-id"] == "TWorld"
    assert hdrs["asdkreqid"] == "TWorld"
    assert hdrs["bundle-id"] == "com.tmobile.tuesdays"
    assert hdrs["x-device-id"] == "dev"


def test_make_device_id_is_urn_gsma_imei():
    did = T.make_device_id()
    plain = _b64(did).decode()
    assert plain.startswith("urn:gsma:imei:")


# --- end-to-end self_provision_dat against a fake brass server ------------------


class _FakeResponse:
    def __init__(self, status: int, data) -> None:
        self.status = status
        self._data = data

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def json(self, content_type=None):
        return self._data


class _FakeBrassServer:
    """Performs the real server side so the client crypto is validated end-to-end."""

    def __init__(self) -> None:
        self._params = dh.DHParameterNumbers(
            T.MODP_GROUP14_P, T.MODP_GROUP14_G
        ).parameters()
        self._by_trans: dict[str, object] = {}
        self.calls: list[str] = []

    def post(self, url: str, *, json: dict, headers: dict, timeout=None):
        if url.endswith("/dat/v2/initRegistration"):
            self.calls.append("init")
            priv = self._params.generate_private_key()
            self._by_trans[json["trans_id"]] = priv
            dat_pk = T.node_js_encode_dh_public(priv.public_key().public_numbers().y)
            return _FakeResponse(200, {"DAT_PK": dat_pk})

        if url.endswith("/dat/v2/token"):
            self.calls.append("token")
            priv = self._by_trans[json["trans_id"]]
            client_y = T.node_js_decode_dh_public(json["Device_PK"])
            client_pub = dh.DHPublicNumbers(
                client_y, dh.DHParameterNumbers(T.MODP_GROUP14_P, T.MODP_GROUP14_G)
            ).public_key()
            shared = priv.exchange(client_pub)
            if len(shared) < 48:
                shared = shared.rjust(256, b"\x00")
            ct = base64.b64decode(json["Device_Attributes"])
            dec = Cipher(
                algorithms.AES(shared[0:32]), modes.CBC(shared[32:48])
            ).decryptor()
            unpad = PKCS7(128).unpadder()
            plaintext = unpad.update(dec.update(ct) + dec.finalize()) + unpad.finalize()
            attrs = json_lib.loads(plaintext)
            pop_pem = attrs["Pop_Signing_Key"]
            dat = _fake_dat_jwt(cnf=pop_pem, usn=headers["x-device-id"])
            return _FakeResponse(200, {"Device_Details": dat, "status": 200})

        raise AssertionError(f"unexpected url {url}")


def _seg(obj) -> str:
    return base64.urlsafe_b64encode(
        json_lib.dumps(obj).encode()
    ).rstrip(b"=").decode()


def _fake_dat_jwt(*, cnf: str, usn: str) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": "test"}
    claims = {
        "iss": "https://brass.account.t-mobile.com",
        "aud": "TWorldDAT",
        "token_type": "dat",
        "device": {"cnf": cnf},
        "cnf": cnf,
        "usn": usn,
        "iat": 1,
        "exp": 1 + 691200,
    }
    return f"{_seg(header)}.{_seg(claims)}.sig"


async def test_self_provision_dat_end_to_end():
    server = _FakeBrassServer()
    km = T.DeviceKeyMaterial.generate()
    result = await T.self_provision_dat(server, "https://brass.example", km)

    assert server.calls == ["init", "token"]
    claims = json_lib.loads(_b64(result.dat.split(".")[1]))
    assert claims["aud"] == "TWorldDAT"
    assert claims["token_type"] == "dat"
    assert claims["usn"] == result.device_id_b64

    # The DAT's cnf must be exactly our RSA PoP public key.
    cnf_key = serialization.load_pem_public_key(claims["cnf"].encode())
    assert (
        cnf_key.public_numbers().n
        == km.rsa_private.public_key().public_numbers().n
    )
    assert claims["device"]["cnf"] == km.pop_public_pem


async def test_self_provision_dat_raises_on_server_error():
    class _ErrServer:
        def post(self, url, *, json, headers, timeout=None):
            return _FakeResponse(400, {"error_code": "Gen_Secret_Error"})

    km = T.DeviceKeyMaterial.generate()
    with pytest.raises(T.DatProvisionError):
        await T.self_provision_dat(_ErrServer(), "https://brass.example", km, retries=0)
