"""Tests for T-Life token-lifetime helpers and PoP-mode expiry handling."""

from __future__ import annotations

import base64
import json

import pytest

from custom_components.syncup_drive.auth import AuthConfig, SyncUpDriveAuthManager
from custom_components.syncup_drive.const import AUTH_TLIFE_POP
from custom_components.syncup_drive.tlife_auth import (
    RAS_POP_EHTS,
    _ras_device,
    build_dat_pop,
    build_sso_refresh_body,
    decode_jwt_exp,
    extract_id_token,
    extract_sso_session,
    token_seconds_remaining,
)


def _jwt(exp: int | None) -> str:
    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    payload = {"exp": exp} if exp is not None else {"sub": "x"}
    return f"{seg({'alg': 'RS256'})}.{seg(payload)}.signature"


def test_decode_jwt_exp():
    assert decode_jwt_exp(_jwt(1798272231)) == 1798272231.0
    assert decode_jwt_exp(f"Bearer {_jwt(123)}") == 123.0
    assert decode_jwt_exp(_jwt(None)) is None
    assert decode_jwt_exp("not.a.jwt.really") is None
    assert decode_jwt_exp("opaque") is None
    assert decode_jwt_exp(None) is None


def test_token_seconds_remaining():
    assert token_seconds_remaining(_jwt(1000), now=400) == 600
    assert token_seconds_remaining(_jwt(1000), now=2000) == -1000
    assert token_seconds_remaining("opaque") is None


def test_extract_amr_status():
    from custom_components.syncup_drive.tlife_auth import extract_amr_status

    done = {
        "data": {"amrStatus": {"swkr": {"status": "completed"}, "swk": {"status": "completed"}}}
    }
    assert extract_amr_status(done) == {
        "swkr": {"status": "completed"},
        "swk": {"status": "completed"},
    }
    assert extract_amr_status({"data": {}}) == {}
    assert extract_amr_status({"data": {"amrStatus": "nope"}}) == {}
    assert extract_amr_status("not-a-dict") == {}


async def test_async_nas_app_auth_populates_details(monkeypatch):
    """A successful swk upgrade fills ``details`` with status/amrStatus/payload."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive import tlife_auth

    swk = _jwt(4102444800)
    payload = {
        "data": {
            "idTokens": [{"id_token.direct": swk}],
            "amrStatus": {"swkr": {"status": "completed"}, "swk": {"status": "completed"}},
        }
    }

    class _Resp:
        status = 200

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def json(self, content_type=None):
            return payload

    class _Session:
        def post(self, url, **kwargs):
            return _Resp()

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    details: dict = {}
    token = await tlife_auth.async_nas_app_auth(
        _Session(),
        "https://brass.example/",
        dat=_jwt(2000000000),
        device_id_b64="dev",
        rsa_private_key=key,
        device_auth_private_key=key,
        user_id="U-1",
        msisdn="15555550100",
        ban="BAN1",
        session_jwt="SJWT",
        details=details,
    )
    assert token == swk
    assert details["http_status"] == 200
    assert details["amr_status"]["swk"]["status"] == "completed"
    assert details["payload"] is payload


def test_build_sso_refresh_body_shape():
    body = build_sso_refresh_body("sso-1", "+15555550100", trans_id="t-1")
    assert body["sso_session_id"] == "sso-1"
    assert body["user_id"] == "+15555550100"
    assert body["client_id"] == "TWorld"
    assert body["web_session"] is True
    assert body["redirect_uri"] == "https://localhost"
    assert "scope" in body and body["trans_id"] == "t-1"


def test_pop_manager_derives_expiry_and_rejects_expired():
    fresh = AuthConfig(mode=AUTH_TLIFE_POP, token=_jwt(9999999999))
    mgr = SyncUpDriveAuthManager(fresh)
    assert mgr._config.expires_at == 9999999999.0
    assert mgr.is_expired is False

    expired = AuthConfig(mode=AUTH_TLIFE_POP, token=_jwt(1))
    mgr2 = SyncUpDriveAuthManager(expired)
    assert mgr2.is_expired is True

    from custom_components.syncup_drive.api import SyncUpDriveAuthError

    with pytest.raises(SyncUpDriveAuthError):
        import asyncio

        asyncio.run(mgr2.async_get_access_token(None))


def test_pop_manager_headers_raw_token_and_subscription_key():
    cfg = AuthConfig(
        mode=AUTH_TLIFE_POP,
        token=_jwt(9999999999),
        subscription_key="subkey",
    )
    headers = SyncUpDriveAuthManager(cfg).get_headers()
    assert headers["authorization"] == cfg.token  # no "Bearer " prefix
    assert headers["x-auth-originator"] == cfg.token
    assert headers["x-subscription-key"] == "subkey"


def test_extract_id_token_reads_direct_not_access_token():
    payload = {
        "access_token": _jwt(1000),  # wrong field (no cnf) — must NOT be returned
        "sso_session_id": "rolled-sso",
        "id_tokens": [{"id_token.direct": "THE-ID-TOKEN"}],
    }
    assert extract_id_token(payload) == "THE-ID-TOKEN"
    assert extract_sso_session(payload) == "rolled-sso"
    assert extract_id_token({}) is None
    assert extract_id_token({"id_tokens": []}) is None
    assert extract_sso_session({}) is None


def test_extract_account_identity_from_access_token_and_nonce():
    from custom_components.syncup_drive.tlife_auth import extract_account_identity

    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    access = f"{seg({'alg': 'RS256'})}.{seg({'accountPicker': {'ban': '111', 'msisdn': '222'}})}.s"
    ban, msisdn = extract_account_identity(access)
    assert ban == "111" and msisdn == "222"

    # No accountPicker -> msisdn falls back to the id_token ``nonce`` claim.
    bare = f"{seg({'alg': 'RS256'})}.{seg({'sub': 'x'})}.s"
    idt = f"{seg({'alg': 'RS256'})}.{seg({'nonce': '333'})}.s"
    ban2, msisdn2 = extract_account_identity(bare, idt)
    assert ban2 is None and msisdn2 == "333"
    assert extract_account_identity(None, None) == (None, None)


def test_build_device_assertion_ps256_and_cnf_binding():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from custom_components.syncup_drive.tlife_auth import build_device_assertion

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tok = build_device_assertion(
        key, msisdn="5551234567", user_id="U-9", device_id="DEV", now=1_000_000
    )
    h, p, _ = tok.split(".")
    hdr = json.loads(base64.urlsafe_b64decode(h + "==="))
    claims = json.loads(base64.urlsafe_b64decode(p + "==="))
    assert hdr == {"alg": "PS256", "typ": "JWT"}
    # Claim set + order mirrors the capture.
    assert list(claims.keys()) == [
        "iat", "exp", "msisdn", "user_id", "device_id", "client_id", "cnf", "iss"
    ]
    assert claims["iss"] == "ASDK" and claims["client_id"] == "TWorld"
    assert claims["exp"] - claims["iat"] == 305
    # cnf is base64(DER SPKI) of the signing key; signature verifies (PSS salt 32).
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert claims["cnf"] == base64.b64encode(der).decode()
    key.public_key().verify(
        base64.urlsafe_b64decode(tok.split(".")[2] + "==="),
        ".".join(tok.split(".")[:2]).encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )


async def test_async_nas_app_auth_rejects_missing_identity():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import async_nas_app_auth

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(RuntimeError, match="missing required identity"):
        await async_nas_app_auth(
            object(),  # session never used — guard fires first
            "https://brass.example",
            dat=_jwt(2000000000),
            device_id_b64="dev",
            rsa_private_key=key,
            device_auth_private_key=key,
            user_id="U-1",
            msisdn="",  # missing -> guard
            ban="",
            session_jwt="",
        )


def test_build_dat_pop_formula_and_header():
    import hashlib

    jwt = pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Provide a value for every signed field except the synthetic trailing "body".
    headers = {f: f"v-{f}" for f in RAS_POP_EHTS if f != "body"}
    body = '{"a":1}'
    token = build_dat_pop(key, headers, body, now=1000)

    header = jwt.get_unverified_header(token)
    assert header == {"typ": "JWT", "alg": "RS256"}  # NB: no "hash" field (unlike API PoP)

    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["ehts"] == ";".join(RAS_POP_EHTS)
    assert claims["exp"] - claims["iat"] == 3600
    # Brass DatPop edts is HEX(sha256(concat of values)), NOT base64url (which the
    # SyncUP-API PoP uses). Sending base64url here yields HTTP 401 Unauthorized client.
    values = {**headers, "body": body}
    joined = "".join(values[f] for f in RAS_POP_EHTS)
    expected = hashlib.sha256(joined.encode()).hexdigest()
    assert claims["edts"] == expected
    assert len(claims["edts"]) == 64 and all(c in "0123456789abcdef" for c in claims["edts"])

    # Signature verifies against the RSA public key.
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    jwt.decode(token, pub, algorithms=["RS256"], options={"verify_exp": False})


async def test_async_mint_id_token_posts_datpop_and_extracts(
    fake_session_cls, fake_response_cls
):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import async_mint_id_token

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dat = _jwt(2000000000)
    id_token = _jwt(1700003600)

    def _seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    access_token = (
        f"{_seg({'alg': 'RS256'})}."
        f"{_seg({'accountPicker': {'ban': '987654321', 'msisdn': '5559998888'}})}.s"
    )
    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                json_data={
                    "id_tokens": [{"id_token.direct": id_token}],
                    "sso_session_id": "rolled-sso",
                    "access_token": access_token,
                    "sessionJWT": "the-session-jwt",
                    "user_id": "U-canonical",
                },
            )
        ]
    )

    result = await async_mint_id_token(
        session,
        "https://brass.example",
        dat=dat,
        device_id_b64="dev-id",
        user_id="U-123",
        sso_session_id="seed-sso",
        rsa_private_key=key,
    )

    assert result.id_token == id_token
    assert result.sso_session_id == "rolled-sso"  # rolled value, not the seed
    # The mint surfaces the swk-upgrade inputs from the same ras/v3/token response.
    assert result.access_token == access_token
    assert result.session_jwt == "the-session-jwt"
    assert result.user_id == "U-canonical"  # canonical id from the response, not the seed
    assert result.ban == "987654321"
    assert result.msisdn == "5559998888"

    method, url, kwargs = session.calls[0]
    assert method == "POST" and url.endswith("/ras/v3/token")
    # Body is sent as raw data (so the signed DatPop body matches the wire), not json=.
    assert "data" in kwargs and "json" not in kwargs
    hdrs = kwargs["headers"]
    assert hdrs["authorization"] == dat
    assert hdrs["x-auth-originator"] == dat
    assert hdrs["token-type-loa"] == "loa0"
    assert hdrs["x-authorization"]  # DatPop present


async def test_tlife_pop_headless_self_refresh_end_to_end():
    """auth.py mints its own DAT + id_token from stored keys + an sso seed.

    Drives the full ``_async_refresh_tlife_pop`` path against a combined fake brass
    server that performs the real DH + AES decrypt for initRegistration/token and
    returns an id_tokens bundle for ras/v3/token — no network, no secrets.
    """
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import dh
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7

    from custom_components.syncup_drive import tlife_dat as T

    km = T.DeviceKeyMaterial.generate()
    rsa_pem, dh_pem = km.to_pems()
    id_token = _jwt(1700003600)
    swk_token = _jwt(1700007200)  # the nas/v1/app/auth upgrade output (what data calls use)

    def _seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    class _Resp:
        def __init__(self, status, data):
            self.status = status
            self._data = data

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def json(self, content_type=None):
            return self._data

    def _group():
        return dh.DHParameterNumbers(T.MODP_GROUP14_P, T.MODP_GROUP14_G)

    nas_bodies: list = []

    class _CombinedBrass:
        def __init__(self):
            self._priv = {}

        def post(self, url, **kw):
            body = kw.get("json")
            if url.endswith("/dat/v2/initRegistration"):
                priv = _group().parameters().generate_private_key()
                self._priv[body["trans_id"]] = priv
                y = priv.public_key().public_numbers().y
                return _Resp(200, {"DAT_PK": T.node_js_encode_dh_public(y)})
            if url.endswith("/dat/v2/token"):
                priv = self._priv[body["trans_id"]]
                client_y = T.node_js_decode_dh_public(body["Device_PK"])
                client_pub = dh.DHPublicNumbers(client_y, _group()).public_key()
                secret = priv.exchange(client_pub)
                if len(secret) < 48:
                    secret = secret.rjust(256, b"\x00")
                ct = base64.b64decode(body["Device_Attributes"])
                dec = Cipher(algorithms.AES(secret[0:32]), modes.CBC(secret[32:48])).decryptor()
                unp = PKCS7(128).unpadder()
                pt = unp.update(dec.update(ct) + dec.finalize()) + unp.finalize()
                pop = json.loads(pt)["Pop_Signing_Key"]
                claims = {"aud": "TWorldDAT", "token_type": "dat", "cnf": pop,
                          "exp": 2000000000, "iat": 1}
                dat = f"{_seg({'alg': 'RS256'})}.{_seg(claims)}.s"
                return _Resp(200, {"Device_Details": dat, "status": 200})
            if url.endswith("/ras/v3/token"):
                assert kw.get("data") is not None and kw.get("json") is None
                assert kw["headers"]["authorization"].count(".") == 2  # the DAT
                assert kw["headers"]["x-authorization"]  # DatPop
                # The swk upgrade sources ban/msisdn/sessionJWT from this response.
                access_token = (
                    f"{_seg({'alg': 'RS256'})}."
                    f"{_seg({'exp': 1700003600, 'accountPicker': {'ban': '123456789', 'msisdn': '5551234567'}})}.s"
                )
                return _Resp(200, {
                    "id_tokens": [{"id_token.direct": id_token}],
                    "sso_session_id": "rolled",
                    "access_token": access_token,
                    "sessionJWT": "session-jwt-value",
                    "user_id": "U-canonical",
                })
            if url.endswith("/nas/v1/app/auth"):
                assert kw.get("data") is not None and kw.get("json") is None
                assert kw["headers"]["authorization"].count(".") == 2  # the DAT
                assert kw["headers"]["x-authorization"]  # DatPop (incl. http-method)
                nas_body = json.loads(kw["data"])
                nas_bodies.append(nas_body)
                assert nas_body["oauthParams"]["amr"] == "swkr swk"
                dev = nas_body["device"]
                assert dev["cnf"].startswith("-----BEGIN PUBLIC KEY-----")
                assert dev["deviceAuthPublicKey"].startswith("-----BEGIN PUBLIC KEY-----")
                assert dev["deviceAssertion"].count(".") == 2
                assert nas_body["user"]["sessionJWT"] == "session-jwt-value"
                assert nas_body["user"]["accountPicker"]["ban"] == "123456789"
                return _Resp(200, {
                    "status": 200,
                    "data": {"idTokens": [{"id_token.direct": swk_token}]},
                })
            raise AssertionError(url)

    cfg = AuthConfig(
        mode=AUTH_TLIFE_POP,
        pop_private_key_pem=rsa_pem,
        dh_private_key_pem=dh_pem,
        sso_session_id="seed-sso",
        user_id="U-1",
        dat_base_url="https://brass.example",
    )
    persisted = {}

    async def _persist(fields):
        persisted.update(fields)

    mgr = SyncUpDriveAuthManager(cfg, on_auth_persist=_persist)
    assert mgr._can_self_refresh is True

    token = await mgr.async_get_access_token(_CombinedBrass())
    # The manager returns the nas-upgraded (swk) token, not the raw ras/v3/token mint.
    assert token == swk_token
    assert cfg.token == swk_token
    assert cfg.dat and cfg.dat_device_id  # DAT self-provisioned + device id recorded
    assert cfg.sso_session_id == "rolled"  # rolled sso stored
    assert persisted["token"] == swk_token
    assert persisted["sso_session_id"] == "rolled"
    assert "dat" in persisted
    # The swk device-auth key is generated once and persisted for reuse across restarts.
    assert cfg.device_auth_private_key_pem
    assert "device_auth_private_key_pem" in persisted

    # The deviceAssertion is a PS256 JWT signed by the device-auth key over the identity
    # claims, with cnf = base64(DER) of that same key (verified against the capture shape).
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    assertion = nas_bodies[0]["device"]["deviceAssertion"]
    hdr = json.loads(base64.urlsafe_b64decode(assertion.split(".")[0] + "==="))
    claims = json.loads(base64.urlsafe_b64decode(assertion.split(".")[1] + "==="))
    assert hdr == {"alg": "PS256", "typ": "JWT"}
    assert claims["iss"] == "ASDK" and claims["client_id"] == "TWorld"
    assert claims["msisdn"] == "5551234567" and claims["user_id"] == "U-canonical"
    auth_pub = serialization.load_der_public_key(base64.b64decode(claims["cnf"]))
    auth_pub.verify(
        base64.urlsafe_b64decode(assertion.split(".")[2] + "==="),
        ".".join(assertion.split(".")[:2]).encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )


def test_ras_device_is_snake_case_with_device_ids():
    dev = _ras_device("DEVID")
    # snake_case schema the ras endpoint expects (NOT the DAT camelCase block)
    assert dev["device_id"] == "DEVID"
    assert dev["x_device_id"] == "DEVID"
    for key in ("device_model", "device_os", "os_version", "sdk_name", "app_pkg_id"):
        assert key in dev
    assert "deviceId" not in dev and "deviceModel" not in dev  # no camelCase leakage


async def test_async_ras_login_posts_code_endpoint_and_detects_mfa(
    fake_session_cls, fake_response_cls
):
    import json as _json

    jwt = pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import (
        RAS_CODE_POP_EHTS,
        async_ras_login,
    )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dat = _jwt(2000000000)
    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                json_data={
                    "actions": [{"action": "validate_2nd_factor"}],
                    "web_view_url": "https://verify.example/mfa",
                    "sso_session_id": "pending-sso",
                    "user_id": "U-9",
                },
            )
        ]
    )

    result = await async_ras_login(
        session,
        "https://brass.example",
        username="5555550100",
        password="pw",
        dat=dat,
        device_id_b64="dev-id",
        rsa_private_key=key,
    )
    assert result.needs_mfa is True
    assert result.web_view_url == "https://verify.example/mfa"
    assert result.sso_session_id == "pending-sso"
    assert result.user_id == "U-9"

    _method, url, kwargs = session.calls[0]
    # First-factor password login hits ras/v3/code, NOT the ras/v3/token exchange.
    assert url.endswith("/ras/v3/code")
    assert "data" in kwargs and "json" not in kwargs  # raw body so DatPop matches
    body = _json.loads(kwargs["data"])
    assert body["web_session"] is False  # password login uses web_session=False
    assert body["platform"] == "android 13"
    assert "device" not in body  # the ras/v3/code body carries no device object

    # The PoP signs exactly the four request headers it is sent with, plus the body.
    hdrs = kwargs["headers"]
    assert hdrs["content-type"] == "application/json; charset=utf-8"
    assert hdrs["accept-language"] == "en-US"
    assert hdrs["x-device-id"] == "dev-id"
    assert hdrs["authorization"] == dat
    assert "token-type-loa" not in hdrs  # not sent on the code call
    claims = jwt.decode(hdrs["x-authorization"], options={"verify_signature": False})
    assert claims["ehts"] == ";".join(RAS_CODE_POP_EHTS)


async def test_async_ras_token_login_posts_token_endpoint_with_long_pop(
    fake_session_cls, fake_response_cls
):
    """The DAT-authorizing password grant: ras/v3/token, long PoP, device object, MFA."""
    import json as _json

    jwt = pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import (
        RAS_POP_EHTS,
        async_ras_token_login,
    )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dat = _jwt(2000000000)
    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                headers={"session_number": "02.sessionnum"},
                json_data={
                    "actions": [{"action": "validate_2nd_factor"}],
                    "web_view_url": "https://account.t-mobile.com/ams/v1/token?x=1",
                    "sso_session_id": "pending-sso",
                    "sessionJWT": "session-jwt-value",
                    "user_id": "U-9",
                },
            )
        ]
    )

    result = await async_ras_token_login(
        session,
        "https://brass.example",
        username="5555550100",
        password="pw",
        dat=dat,
        device_id_b64="urn-usn-b64",
        rsa_private_key=key,
    )
    assert result.needs_mfa is True
    assert result.web_view_url.endswith("/ams/v1/token?x=1")
    assert result.sso_session_id == "pending-sso"
    assert result.user_id == "U-9"
    # Carries the binding inputs forward to the swk upgrade / data calls.
    assert result.session_jwt == "session-jwt-value"
    assert result.session_number == "02.sessionnum"

    _method, url, kwargs = session.calls[0]
    # The authorizing password call hits ras/v3/token (NOT ras/v3/code).
    assert url.endswith("/ras/v3/token")
    assert "data" in kwargs and "json" not in kwargs  # raw body so DatPop matches
    body = _json.loads(kwargs["data"])
    assert body["password"] == "pw"
    assert body["platform"] == "android"  # token grant keeps plain "android"
    # Unlike ras/v3/code, the token grant carries the flat device object, device_id==usn.
    assert body["device"]["device_id"] == "urn-usn-b64"
    assert body["device"]["x_device_id"] == "urn-usn-b64"

    # Full app-shell headers + the long DatPop (same family the live mint uses).
    hdrs = kwargs["headers"]
    assert hdrs["authorization"] == dat
    assert hdrs["x-auth-originator"] == dat  # present on the token call (not the code call)
    assert "token-type-loa" in hdrs
    claims = jwt.decode(hdrs["x-authorization"], options={"verify_signature": False})
    assert claims["ehts"] == ";".join(RAS_POP_EHTS)
    assert claims["ehts"].count(";") >= 30  # the long 33-field set, not the 4-header one


def test_rsa_pkcs1v15_encrypt_roundtrips_and_randomises():
    """eui field encryptor: PKCS#1 v1.5, base64 out, decrypts back, differs per call."""
    import base64 as _b64

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from custom_components.syncup_drive.tlife_auth import rsa_pkcs1v15_encrypt

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    ct1 = rsa_pkcs1v15_encrypt("1234567890", pub_pem)
    ct2 = rsa_pkcs1v15_encrypt("1234567890", pub_pem)
    assert ct1 != ct2  # PKCS#1 v1.5 random padding
    raw = _b64.b64decode(ct1)
    assert len(raw) == 256  # RSA-2048 block
    back = key.decrypt(raw, padding.PKCS1v15()).decode("utf-8")
    assert back == "1234567890"

    # Also accepts a bare-base64 (no PEM markers) key, as the SDK stores it.
    bare = "".join(line for line in pub_pem.splitlines() if "-----" not in line)
    back2 = key.decrypt(_b64.b64decode(rsa_pkcs1v15_encrypt("99", bare)), padding.PKCS1v15())
    assert back2.decode("utf-8") == "99"


async def test_async_guest_token_mints_sidweb_bearer(fake_session_cls, fake_response_cls):
    from custom_components.syncup_drive.tlife_auth import async_guest_token

    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                json_data={
                    "access_token": "GUEST-ACCESS",
                    "id_token": "GUEST-ID",
                    "refresh_token": "GUEST-REFRESH",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
            )
        ]
    )
    result = await async_guest_token(session, cnf_public_pem="-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----")
    assert result.access_token == "GUEST-ACCESS"
    assert result.id_token == "GUEST-ID" and result.expires_in == 3600

    _method, url, kwargs = session.calls[0]
    assert url.endswith("/guest/v1/tokens")
    body = kwargs["json"]
    assert body["client_id"] == "SIDWeb" and body["cnf"].startswith("-----BEGIN PUBLIC KEY")
    assert "authorization" not in {k.lower() for k in kwargs["headers"]}  # guest mint is unauthed


def test_build_eui_pop_shape_and_edts():
    """eui PoP: RS256, v/jti claims, exact ehts, base64url(sha256) edts."""
    import base64 as _b64
    import hashlib as _hl

    jwt = pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import (
        EUI_POP_EHTS,
        build_eui_pop,
        eui_pop_edts,
    )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    headers = {
        "accept-language": "en",
        "language-pref": "en",
        "application-id": "BRASS",
        "x-das-tracking-id": "das-abc",
    }
    body = '{"a":1}'
    pop = build_eui_pop(key, headers, body)
    claims = jwt.decode(pop, options={"verify_signature": False})
    assert claims["ehts"] == ";".join(EUI_POP_EHTS)
    assert claims["v"] == 1 and claims["jti"]
    # edts is base64url(sha256(concat of header values + body)), no padding.
    concat = "en" + "en" + "BRASS" + "das-abc" + body
    want = _b64.urlsafe_b64encode(_hl.sha256(concat.encode()).digest()).rstrip(b"=").decode()
    assert claims["edts"] == want
    assert claims["edts"] == eui_pop_edts(EUI_POP_EHTS, {**headers, "body": body})
    assert "=" not in claims["edts"] and "+" not in claims["edts"]  # url-safe, unpadded


async def test_async_eui_request_and_verify_otp(fake_session_cls, fake_response_cls):
    """initSession -> sendOtp -> verifyOtp drives through, RSA-encrypting the fields."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from custom_components.syncup_drive.tlife_auth import (
        async_eui_request_otp,
        async_eui_verify_otp,
    )

    pop_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_pub = pop_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_pub = server_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                json_data={
                    "serverPubKey": server_pub,
                    "iamSessionId": "02.iam",
                    "sessionNumber": "02.sn",
                    "userId": "uid:U-9",
                    "isRSAEncryptionEnabled": True,
                    "actions": [
                        {
                            "action": "validate_2nd_factor",
                            "smsTempPinDetails": [{"phNumber": "ENCRYPTED-HANDLE"}],
                        }
                    ],
                },
            ),
            fake_response_cls(status=200, json_data={"serverPubKey": server_pub}),
            fake_response_cls(
                status=200,
                json_data={
                    "accessToken": "VERIFIED-ACCESS",
                    "scope": "openid",
                    "expiryDate": "Sat, 26 Dec 2026 08:03:07 GMT",
                    "tmobileid": "TMOID",
                    "userId": "uid:U-9",
                },
            ),
        ]
    )

    ctx = await async_eui_request_otp(
        session,
        "https://account.invalid",
        guest_token="GUEST",
        pop_private_key=pop_key,
        client_pub_pem=client_pub,
        msisdn="5555550100",
        user_id="uid:U-9",
    )
    assert ctx.login_id == "ENCRYPTED-HANDLE" and ctx.server_pub_pem == server_pub
    assert ctx.user_id == "uid:U-9" and ctx.iam_session_id == "02.iam"

    # initSession sent the msisdn in PLAINTEXT; sendOtp sent it RSA-encrypted (not plaintext).
    import json as _json

    init_body = _json.loads(session.calls[0][2]["data"])
    send_body = _json.loads(session.calls[1][2]["data"])
    assert init_body["loginHint"] == "5555550100"
    assert send_body["loginHint"] != "5555550100" and send_body["loginId"] == "ENCRYPTED-HANDLE"
    assert session.calls[0][1].endswith("/eui/v1/initSession")
    assert session.calls[1][1].endswith("/eui/v1/sendOtp")

    verify = await async_eui_verify_otp(
        session,
        "https://account.invalid",
        ctx=ctx,
        otp="123456",
        msisdn="5555550100",
        guest_token="GUEST",
        pop_private_key=pop_key,
        client_pub_pem=client_pub,
    )
    assert verify["accessToken"] == "VERIFIED-ACCESS"
    verify_body = _json.loads(session.calls[2][2]["data"])
    assert verify_body["verificationPin"] != "123456"  # encrypted
    assert session.calls[2][1].endswith("/eui/v1/verifyOtp")


def test_parse_sso_redirect_extracts_session():
    import json as _json
    import urllib.parse as _u

    from custom_components.syncup_drive.tlife_auth import parse_sso_redirect

    blob = _json.dumps(
        {"access_token": "AT", "sso_session_id": "02.VERIFIED", "user_id": "U-9"}
    )
    loc = "https://localhost?access_token=" + _u.quote(blob) + "&state=false"
    out = parse_sso_redirect(loc)
    assert out["sso_session_id"] == "02.VERIFIED" and out["user_id"] == "U-9"
    assert out["access_token"] == "AT"


async def test_async_eui_sdk_form_submit_parses_redirect(fake_session_cls, fake_response_cls):
    import json as _json
    import urllib.parse as _u

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    from custom_components.syncup_drive.tlife_auth import (
        SDK_FORM_SUBMIT_POP_EHTS,
        async_eui_sdk_form_submit,
        build_sdk_form_submit_pop_body,
    )

    jwt = pytest.importorskip("jwt")
    pop_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verify_resp = {
        "accessToken": "VERIFIED-ACCESS",
        "scope": "openid",
        "expiryDate": "Sat, 26 Dec 2026 08:03:07 GMT",
        "tmobileid": "TMOID",
        "userId": "uid:U-9",
    }
    # The PoP body excludes authorization/x-authorization/accept-language, in fixed order.
    pop_body = build_sdk_form_submit_pop_body(verify_resp, trans_id="t_1")
    assert list(pop_body.keys()) == [
        "accessToken", "scope", "expiryDate", "tmobileId",
        "userId", "redirectUri", "state", "transId",
    ]
    assert pop_body["tmobileId"] == "TMOID" and pop_body["redirectUri"] == "https://localhost"

    redirect_blob = _json.dumps({"sso_session_id": "02.DONE", "access_token": "FINAL", "user_id": "uid:U-9"})
    session = fake_session_cls(
        [
            fake_response_cls(
                status=302,
                headers={"location": "https://localhost?access_token=" + _u.quote(redirect_blob)},
                json_data=None,
            )
        ]
    )
    verified = await async_eui_sdk_form_submit(
        session,
        "https://account.invalid",
        verify_resp=verify_resp,
        trans_id="t_1",
        pop_private_key=pop_key,
        guest_token="GUEST",
    )
    assert verified["sso_session_id"] == "02.DONE"

    _m, url, kwargs = session.calls[0]
    assert url.endswith("/ams/v1/sdk-form-submit")
    assert kwargs["headers"]["content-type"] == "application/x-www-form-urlencoded"
    form = kwargs["data"]
    assert form["authorization"] == "Bearer GUEST"
    assert "x-authorization" in form and form["accept-language"] == "en"
    # the PoP signs accept-language + JSON.stringify(pop_body); ehts is the short set.
    claims = jwt.decode(form["x-authorization"], options={"verify_signature": False})
    assert claims["ehts"] == ";".join(SDK_FORM_SUBMIT_POP_EHTS)


async def test_async_eui_authenticate_and_web_verify(fake_session_cls, fake_response_cls):
    """eui web login (option E): authenticate(password) + web verifyOtp(code)."""
    import json as _json

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from custom_components.syncup_drive.tlife_auth import (
        async_eui_authenticate,
        async_eui_web_verify_otp,
        build_eui_authenticate_body,
    )

    pop_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_pub = server_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    # authenticate: password step -> next action (SMS auto-sent here).
    session = fake_session_cls(
        [
            fake_response_cls(
                status=200,
                json_data={"action": "msisdn_otp_verify", "otpSent": True, "authMethods": ["msisdn_otp"]},
            ),
            fake_response_cls(
                status=200,
                json_data={"accessToken": "WEB-VERIFIED", "scope": "openid", "userId": "uid:U-9"},
            ),
        ]
    )
    auth = await async_eui_authenticate(
        session, "https://account.invalid", guest_token="G", pop_private_key=pop_key,
        server_pub_pem=server_pub, username="5555550100", password="pw&x",
    )
    assert auth["action"] == "msisdn_otp_verify"
    _m, url, kw = session.calls[0]
    assert url.endswith("/eui/v1/authenticate")
    body = _json.loads(kw["data"])
    assert body["loginId"] == "5555550100" and body["flowIndicator"] == "LOGIN"
    assert body["clientId"] == "TWorld"  # camelCase oauth authParams
    # password is RSA-encrypted (not plaintext), of encodeURIComponent("pw&x").
    assert body["password"] != "pw&x"
    import base64 as _b64
    dec = server_key.decrypt(_b64.b64decode(body["password"]), padding.PKCS1v15()).decode()
    assert dec == "pw%26x"  # '&' -> %26

    verify = await async_eui_web_verify_otp(
        session, "https://account.invalid", guest_token="G", pop_private_key=pop_key,
        server_pub_pem=server_pub, username="5555550100", otp="123456",
    )
    assert verify["accessToken"] == "WEB-VERIFIED"
    vbody = _json.loads(session.calls[1][2]["data"])
    assert vbody["userId"] == "5555550100" and vbody["authenticatorType"] == "sms_pin"
    assert vbody["verificationPin"] != "123456"  # encrypted

    # body builder keeps the oauth params + the login fields.
    b = build_eui_authenticate_body("u", "ENC", trans_id="t1")
    assert b["loginId"] == "u" and b["password"] == "ENC" and b["transId"] == "t1"
