"""T-Life token-lifetime helpers and the headless id_token mint (``ras/v3/token``).

Reverse-engineered from a T-Life 12.6.1 capture and an unpacked ``com.tmobile.asdk``;
see ``docs/TLIFE_SELFPROVISION_HANDOFF.md`` / ``docs/TLIFE_RECON_FINDINGS.md``.

Token model (decoded from the capture):

* **DAT** — ``aud=TWorldDAT``, ``token_type=dat``, 8-day, ``cnf``-bound to the device
  RSA key. Minted (phone-free) by :mod:`.tlife_dat`. Used as ``authorization`` /
  ``x-auth-originator`` on the ``ras/v3/token`` call.
* **id_token** — ``id_tokens[0]["id_token.direct"]`` from ``ras/v3/token``:
  ``aud=TWorld``, ``token_type=id_token``, 1-hour, ``cnf``-bound. **This is what the
  SyncUP API uses in its ``authorization`` header.**
* ``access_token`` (``aud=TWorld``, 1 h, **no cnf**) — brass profile calls only; it is
  *not* the API credential. An earlier version of this module mistakenly read it.

This module provides:

* **Expiry parsing** (``decode_jwt_exp`` / ``token_seconds_remaining``).
* **``extract_id_token`` / ``extract_sso_session``** — pull the right fields out of a
  ``ras/v3/token`` response.
* **``async_mint_id_token``** — the full headless id_token refresh: build the
  ``sso_session`` body, sign the brass **DatPop** (``x-authorization``), present the
  DAT, POST ``ras/v3/token``, and return the 1-hour id_token + the rolled
  ``sso_session_id``. The ``sso_session_id`` + ``user_id`` are supplied once by the
  user (from a completed T-Mobile ID login — never scripted here); everything after
  that is headless.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

RAS_TOKEN_PATH = "ras/v3/token"
# First-factor password login endpoint (env key API_AUTH_CODE). The password body goes
# here, NOT to ras/v3/token (API_TOKEN), which is only the later code/sso -> id_token
# exchange. Posting the password body to ras/v3/token is refused "Unauthorized client".
RAS_CODE_PATH = "ras/v3/code"
DEFAULT_SCOPE = (
    "TMO_ID_profile extended_lines consent associated_lines openid role ban_roles"
)

# The ras/v3/code PoP (x-authorization) signs ONLY the four request headers it is sent
# with, in this order, plus the body — exactly as the SDK's PopImpl.signPostWithPop does.
# This is NOT the long RAS_POP_EHTS set (that was inferred and is rejected here). edts is
# still hex(sha256(concat of values)); no ``hash`` JWT header. Verified live 2026-12-26.
RAS_CODE_CONTENT_TYPE = "application/json; charset=utf-8"
RAS_CODE_POP_EHTS: tuple[str, ...] = (
    "content-type",
    "accept-language",
    "x-device-id",
    "authorization",
    "body",
)

# The brass "DatPop" x-authorization ehts for ras/v3/token (and dat profile calls),
# verbatim from the capture. Note this differs from the SyncUP API PoP: there is no
# ``hash`` header field and no synthetic ``http-method``/``uri`` — the signed set is
# the app-shell headers + the DAT in authorization/x-auth-originator + token-type-loa
# + the request body. ``edts`` = base64url(sha256(concat of each value, in order)).
RAS_POP_EHTS: tuple[str, ...] = (
    "accept-language",
    "asdkReqId",
    "channel-id",
    "trans-id",
    "content-type",
    "accept",
    "x-device-id",
    "activity-id",
    "interaction-id",
    "timestamp",
    "bundle-id",
    "app-mode",
    "app-main-cycle-id",
    "app-child-cycle-id",
    "asdkEnv",
    "device-oem",
    "device-model",
    "device-os",
    "device-os-version",
    "device-language",
    "app-version",
    "app-build",
    "user-agent",
    "device-network",
    "asdk-version",
    "device-push-permission",
    "device-bio-permission",
    "device-camera-permission",
    "device-location-permission",
    "authorization",
    "x-auth-originator",
    "token-type-loa",
    "body",
)
RAS_POP_TTL_SECONDS = 3600
TOKEN_TYPE_LOA = "loa0"

# nas/v1/app/auth upgrades the base id_token to a device-key-attested one
# (``amr`` gains ``swk``), which is what the SyncUP data gateway requires — the raw
# ras/v3/token id_token (no ``swk``) is rejected 401 on profile/dashboard. It is authed
# by the DAT (authorization/x-auth-originator), after the ras sso mint has bound the DAT
# to the session. Its PoP is the SyncUP-API flavour (base64url ``edts``, ``hash:"Base64"``
# header — NOT the brass hex DatPop), signed by :class:`pop.PopSigner`. The ehts is
# RAS_POP_EHTS with ``http-method`` inserted before ``body``, verified against the capture.
NAS_APP_AUTH_PATH = "nas/v1/app/auth"
NAS_POP_EHTS: tuple[str, ...] = (*RAS_POP_EHTS[:-1], "http-method", "body")
# oauthParams ``amr`` requesting the software-key upgrade, verbatim from the capture.
NAS_AMR = "swkr swk"
# app/device blocks for the nas body (forge-able app-identity constants, like
# RAS_DEVICE_META; signed into the DatPop body, so sent exactly as constructed).
NAS_APP_META: dict[str, Any] = {
    "applicationId": "ASDK 2.0",
    "appMode": "foreground",
    "apiVersion": "1.1.0",
    "asdkVersion": "11.21.5",
    "appVersion": "12.6.1",
    "appBuild": "12.6.1",
    "os": "Android",
    "appPackageId": "com.tmobile.tuesdays",
    "sdkName": "asdk",
    "sdkVersion": "11.21.5",
    "osVersion": "37",
}
NAS_DEVICE_META: dict[str, Any] = {
    "model": "Pixel 7",
    "os": "Android",
    "osVersion": "17",
    "sdkVersion": "11.21.5",
    "appVersion": "12.6.1",
    "appPackageId": "com.tmobile.tuesdays",
    "lang": "en",
    "sdkName": "asdk",
    "deviceName": "panther",
    "make": "Google",
    "network": "Wifi",
    "type": "Mobile",
    "deviceOem": "Google",
    "devicePermissionPush": "yes",
    "devicePermissionLocation": "yes",
    "devicePermissionBio": "true",
    "deviceOs": "Android",
    "deviceOsVersion": "37",
    "deviceLanguage": "en",
    "appBuild": "12.6.1",
    "deviceModel": "Pixel 7",
    "asdkVersion": "11.21.5",
    "manufacturer": "Google",
    "language": "en",
    "fcmId": "",
}

# deviceAssertion lifetime: the capture signs iat/exp 305 s apart (iss "ASDK", PS256).
NAS_ASSERTION_TTL_SECONDS = 305

# The ras/v3/token ``device`` object uses a DIFFERENT (snake_case) schema than the
# DAT endpoints' camelCase block — verbatim from the capture. Sending the camelCase
# DAT block here means the server can't read ``device_id``/``x_device_id`` and the
# login is refused with HTTP 401 "Unauthorized client". Values are forge-able.
RAS_DEVICE_META: dict[str, Any] = {
    "type": "Mobile",
    "os": "Android",
    "os_version": "17",
    "make": "Google",
    "manufacturer": "Google",
    "model": "Pixel 7",
    "device_model": "Pixel 7",
    "device_name": "panther",
    "device_oem": "Google",
    "device_os": "Android",
    "device_os_version": "37",
    "network": "Wifi",
    "lang": "en",
    "language": "en",
    "device_language": "en",
    "app_pkg_id": "com.tmobile.tuesdays",
    "app_version": "12.6.1",
    "app_build": "12.6.1",
    "sdk_name": "asdk",
    "sdk_version": "11.21.5",
    "asdk_version": "11.21.5",
    "device_permission_bio": "false",
    "device_permission_location": "no",
    "device_permission_push": "no",
    "fcmId": "",
    "fcm_token": "",
}


def _ras_device(device_id_b64: str, device_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build the snake_case ``device`` object the ras/v3/token endpoint expects."""
    device = dict(RAS_DEVICE_META)
    if device_meta:
        device.update(device_meta)
    device["device_id"] = device_id_b64
    device["x_device_id"] = device_id_b64
    return device


def _b64url_json(segment: str) -> dict[str, Any]:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))


def decode_jwt_exp(token: str | None) -> float | None:
    """Return the ``exp`` (epoch seconds) of a JWT, or None if unavailable."""
    if not token or not isinstance(token, str):
        return None
    raw = token[7:] if token.lower().startswith("bearer ") else token
    parts = raw.split(".")
    if len(parts) < 2:
        return None
    try:
        exp = _b64url_json(parts[1]).get("exp")
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        return float(exp)
    return None


def token_seconds_remaining(token: str | None, *, now: float | None = None) -> float | None:
    """Seconds until the token's ``exp``; negative if expired; None if unknown."""
    exp = decode_jwt_exp(token)
    if exp is None:
        return None
    return exp - (now if now is not None else time.time())


def extract_id_token(payload: Any) -> str | None:
    """Return ``id_tokens[0]["id_token.direct"]`` from a ``ras/v3/token`` response.

    This is the 1-hour, ``cnf``-bound token the SyncUP API expects in
    ``authorization`` — **not** the top-level ``access_token`` (which lacks ``cnf``).
    """
    if not isinstance(payload, dict):
        return None
    tokens = payload.get("id_tokens")
    if isinstance(tokens, list):
        for item in tokens:
            if isinstance(item, dict):
                value = item.get("id_token.direct") or item.get("id_token")
                if isinstance(value, str) and value:
                    return value
    return None


def extract_sso_session(payload: Any) -> str | None:
    """Return the (rolled) ``sso_session_id`` from a ``ras/v3/token`` response."""
    if isinstance(payload, dict):
        value = payload.get("sso_session_id")
        if isinstance(value, str) and value:
            return value
    return None


def extract_access_token(payload: Any) -> str | None:
    """Return the top-level ``access_token`` from a ``ras/v3/token`` response.

    This is *not* the API credential (it lacks ``cnf``), but it carries the
    ``accountPicker`` claim (ban + msisdn) the nas/v1/app/auth swk upgrade needs.
    """
    if isinstance(payload, dict):
        value = payload.get("access_token")
        if isinstance(value, str) and value:
            return value
    return None


def extract_session_jwt(payload: Any) -> str | None:
    """Return the top-level ``sessionJWT`` from a ``ras/v3/token`` response.

    Passed verbatim as ``user.sessionJWT`` in the nas/v1/app/auth swk-upgrade body.
    """
    if isinstance(payload, dict):
        value = payload.get("sessionJWT")
        if isinstance(value, str) and value:
            return value
    return None


def _jwt_claims(token: str | None) -> dict[str, Any]:
    """Decode a JWT's payload claims (unverified), or ``{}`` if unavailable."""
    if not token or not isinstance(token, str):
        return {}
    raw = token[7:] if token.lower().startswith("bearer ") else token
    parts = raw.split(".")
    if len(parts) < 2:
        return {}
    try:
        claims = _b64url_json(parts[1])
    except (ValueError, TypeError, json.JSONDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def extract_account_identity(
    access_token: str | None, id_token: str | None = None
) -> tuple[str | None, str | None]:
    """Return ``(ban, msisdn)`` for the swk upgrade from the mint response tokens.

    ``ban`` + ``msisdn`` live in the ``access_token``'s ``accountPicker`` claim
    (``{ban, msisdn, bb}``); ``msisdn`` also equals the ``id_token`` ``nonce`` claim,
    used as a fallback. Both feed nas/v1/app/auth (``user.accountPicker.ban`` and the
    device assertion's ``msisdn``). Verified against the 12.6.1 capture.
    """
    ban: str | None = None
    msisdn: str | None = None
    picker = _jwt_claims(access_token).get("accountPicker")
    if isinstance(picker, dict):
        if isinstance(picker.get("ban"), str) and picker["ban"]:
            ban = picker["ban"]
        if isinstance(picker.get("msisdn"), str) and picker["msisdn"]:
            msisdn = picker["msisdn"]
    if msisdn is None:
        nonce = _jwt_claims(id_token).get("nonce")
        if isinstance(nonce, str) and nonce:
            msisdn = nonce
    return ban, msisdn


def build_sso_refresh_body(
    sso_session_id: str,
    user_id: str,
    *,
    client_id: str = "TWorld",
    scope: str = DEFAULT_SCOPE,
    device: dict[str, Any] | None = None,
    trans_id: str | None = None,
) -> dict[str, Any]:
    """Assemble the ``ras/v3/token`` body for an sso_session id_token exchange."""
    return {
        "client_id": client_id,
        "sso_session_id": sso_session_id,
        "user_id": user_id,
        "login_hint": user_id,
        "platform": "android",
        "trans_id": trans_id or str(uuid.uuid4()),
        "scope": scope,
        "access_type": "offline",
        "response_type": "code",
        "approval_prompt": "auto",
        "redirect_uri": "https://localhost",
        "state": "false",
        "display": "sdk",
        "re_auth": "auto",
        "response_selection": "id_token.direct",
        "web_session": True,
        "keep_me_logged_in": False,
        "linelinkoption": "skip",
        "isLinkALineFlow": "false",
        "device": device or {},
    }


def datpop_edts(ehts_fields: tuple[str, ...] | list[str], values: dict[str, str]) -> str:
    """Compute the brass ``DatPop`` ``edts``: **hex**(sha256(concat of values)).

    Unlike the SyncUP-API PoP (which base64url-encodes the digest and advertises it
    with a ``hash:"Base64"`` JWT header), the brass/``ras``/``dat`` DatPop encodes the
    digest as lowercase hex and carries no ``hash`` header. Sending base64url here is
    rejected server-side as HTTP 401 "Unauthorized client". Verified against the
    captured working request.
    """
    lut = {k.lower(): v for k, v in values.items()}
    joined = "".join(lut.get(f.lower(), "") for f in ehts_fields)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


# --- eui/v1 MFA (route H2) primitives ---------------------------------------
# The second factor is an encrypted eui/v1 API flow (see KNOWLEDGE_BASE "The eui/v1
# MFA protocol"). These are the two fully-known building blocks: the guest token the
# eui calls are bearer-authed with, and the RSA field-encryptor they use.
TLIFE_GUEST_AUTH_URL = "https://adn.t-mobile.com/guest-auth/prd01/guest/v1/tokens"
EUI_GUEST_CLIENT_ID = "SIDWeb"


def rsa_pkcs1v15_encrypt(plaintext: str, public_key_pem: str) -> str:
    """Encrypt ``plaintext`` for the eui ``serverPubKey`` exactly as the SDK does.

    Reproduces ``com.tmobile.commonssdk.utils.RSAEncryption.encryptString``:
    ``RSA/ECB/PKCS1Padding`` (PKCS#1 v1.5) over the UTF-8 bytes, standard base64 out.
    PKCS#1 v1.5 randomises padding, so each call's ciphertext differs (matches the
    capture, where ``loginHint`` differs per request). The key is a PEM
    SubjectPublicKeyInfo as returned in the eui ``serverPubKey`` field.
    """
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    key = public_key_pem
    if "BEGIN" not in key:  # bare base64 DER -> wrap as PEM
        key = "-----BEGIN PUBLIC KEY-----\n" + key + "\n-----END PUBLIC KEY-----\n"
    pub = load_pem_public_key(key.encode("ascii"))
    ct = pub.encrypt(plaintext.encode("utf-8"), padding.PKCS1v15())
    return base64.b64encode(ct).decode("ascii")


@dataclass
class GuestTokenResult:
    """The SIDWeb guest token the eui/v1 OTP calls are bearer-authed with."""

    access_token: str
    id_token: str | None = None
    refresh_token: str | None = None
    expires_in: int | None = None


async def async_guest_token(
    session: Any,
    *,
    cnf_public_pem: str,
    url: str = TLIFE_GUEST_AUTH_URL,
    client_id: str = EUI_GUEST_CLIENT_ID,
    timeout: float = 15.0,
) -> GuestTokenResult:
    """Mint a cnf-bound SIDWeb guest token (``guest-auth/.../guest/v1/tokens``).

    No auth; the body is just ``{"cnf": <our RSA public PEM>, "client_id": "SIDWeb"}``.
    The returned ``access_token`` (iss ``api.t-mobile.com/oauth2/v6``, ``app_typ:guest``)
    is the bearer for ``eui/v1/initSession|sendOtp|verifyOtp``.
    """
    import aiohttp

    body = {"cnf": cnf_public_pem, "client_id": client_id}
    try:
        async with session.post(
            url,
            json=body,
            headers={"content-type": "application/json", "accept": "application/json"},
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise RuntimeError("Timed out minting the SIDWeb guest token") from err

    access = payload.get("access_token") if isinstance(payload, dict) else None
    if status != 200 or not access:
        raise RuntimeError(
            f"guest-auth token mint failed (HTTP {status}): {_response_detail(payload)}"
        )
    return GuestTokenResult(
        access_token=access,
        id_token=payload.get("id_token"),
        refresh_token=payload.get("refresh_token"),
        expires_in=payload.get("expires_in"),
    )


# The eui PoP signs a short header set + body with a base64url(sha256) edts and carries
# v/jti claims (verified against the capture). initSession/sendOtp/verifyOtp share one set;
# ams/v1/sdk-form-submit uses a shorter one.
EUI_POP_EHTS: tuple[str, ...] = (
    "accept-language",
    "language-pref",
    "application-id",
    "x-das-tracking-id",
    "body",
)
SDK_FORM_SUBMIT_POP_EHTS: tuple[str, ...] = ("accept-language", "body")


def eui_pop_edts(ehts_fields: tuple[str, ...] | list[str], values: dict[str, str]) -> str:
    """eui ``edts``: **base64url**(sha256(concat of values)), no padding (verified)."""
    lut = {k.lower(): v for k, v in values.items()}
    joined = "".join(lut.get(f.lower(), "") for f in ehts_fields)
    digest = hashlib.sha256(joined.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_eui_pop(
    rsa_private_key: Any,
    headers: dict[str, str],
    body: str,
    *,
    ehts_fields: tuple[str, ...] | list[str] = EUI_POP_EHTS,
    ttl: int = RAS_POP_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Sign the eui ``x-authorization`` PoP (RS256; ``v``/``jti`` claims, b64url ``edts``).

    Signed by the **cnf/clientPubKey** private key (the key the guest token is bound to),
    proving possession. ``headers`` must carry a value for every ``ehts`` field except
    ``body``. Distinct from :func:`build_dat_pop` (hex ``edts``, no ``v``/``jti``).
    """
    import jwt as _pyjwt

    fields = list(ehts_fields)
    values: dict[str, str] = dict(headers)
    values["body"] = body
    issued = int(now if now is not None else time.time())
    claims = {
        "iat": issued,
        "exp": issued + int(ttl),
        "v": 1,
        "jti": str(uuid.uuid4()),
        "ehts": ";".join(fields),
        "edts": eui_pop_edts(fields, values),
    }
    return _pyjwt.encode(claims, rsa_private_key, algorithm="RS256", headers={"typ": "JWT"})


def build_dat_pop(
    rsa_private_key: Any,
    headers: dict[str, str],
    body: str,
    *,
    ehts_fields: tuple[str, ...] | list[str] = RAS_POP_EHTS,
    ttl: int = RAS_POP_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Sign a brass **DatPop** ``x-authorization`` JWT (RS256, no ``hash`` header).

    ``headers`` must contain a value for every ``ehts`` field except ``body`` (which
    is passed separately and must be the exact request body string that will be
    POSTed). ``edts`` is hex-encoded (see :func:`datpop_edts`).
    """
    import jwt as _pyjwt

    fields = list(ehts_fields)
    values: dict[str, str] = dict(headers)
    values["body"] = body
    issued = int(now if now is not None else time.time())
    claims = {
        "iat": issued,
        "exp": issued + int(ttl),
        "ehts": ";".join(fields),
        "edts": datpop_edts(fields, values),
    }
    return _pyjwt.encode(claims, rsa_private_key, algorithm="RS256", headers={"typ": "JWT"})


def _ras_headers(device_id_b64: str, dat: str, *, trans_id: str) -> dict[str, str]:
    """App-shell headers for ``ras/v3/token`` incl. the DAT and ``token-type-loa``."""
    from .tlife_dat import dat_headers

    headers = dat_headers(device_id_b64, trans_id=trans_id)
    headers["authorization"] = dat
    headers["x-auth-originator"] = dat
    headers["token-type-loa"] = TOKEN_TYPE_LOA
    return headers


@dataclass
class IdTokenResult:
    """Outcome of a headless id_token mint.

    Beyond the 1-hour id_token, the mint surfaces the inputs the nas/v1/app/auth swk
    upgrade needs (all from the same ``ras/v3/token`` response): the ``access_token``
    (carries ``accountPicker``), the ``sessionJWT``, the canonical ``user_id``, and the
    derived ``ban`` / ``msisdn``.
    """

    id_token: str
    sso_session_id: str
    expires_at: float | None
    # The ``session_number`` response header, used as the ``session-id`` header
    # (PoP-signed) on every SyncUP data call. None if the server omitted it.
    session_number: str | None = None
    # Inputs for the nas/v1/app/auth swk upgrade (see :func:`async_nas_app_auth`).
    access_token: str | None = None
    session_jwt: str | None = None
    user_id: str | None = None
    ban: str | None = None
    msisdn: str | None = None


async def async_mint_id_token(
    session: Any,
    dat_base_url: str,
    *,
    dat: str,
    device_id_b64: str,
    user_id: str,
    sso_session_id: str,
    rsa_private_key: Any,
    device_meta: dict[str, Any] | None = None,
    scope: str = DEFAULT_SCOPE,
    client_id: str = "TWorld",
    timeout: float = 15.0,
) -> IdTokenResult:
    """Mint a fresh 1-hour id_token from an ``sso_session_id`` (headless refresh).

    Presents ``dat`` as ``authorization``/``x-auth-originator``, signs the DatPop
    over the exact body + headers, POSTs ``ras/v3/token`` and returns the
    ``id_tokens[0]["id_token.direct"]`` token plus the rolled ``sso_session_id``.
    """
    import aiohttp

    trans_id = str(uuid.uuid4())
    device = _ras_device(device_id_b64, device_meta)

    body_obj = build_sso_refresh_body(
        sso_session_id,
        user_id,
        client_id=client_id,
        scope=scope,
        device=device,
        trans_id=trans_id,
    )
    # Serialise once and send as raw data so the signed ``body`` matches the wire.
    body_str = json.dumps(body_obj, separators=(",", ":"))

    headers = _ras_headers(device_id_b64, dat, trans_id=trans_id)
    headers["x-authorization"] = build_dat_pop(rsa_private_key, headers, body_str)

    url = dat_base_url.rstrip("/") + "/" + RAS_TOKEN_PATH
    try:
        async with session.post(
            url,
            data=body_str,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            # The session handle for SyncUP data calls rides in a response HEADER.
            resp_headers = getattr(response, "headers", None) or {}
            session_number = resp_headers.get("session_number") or resp_headers.get(
                "session-number"
            )
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise RuntimeError("Timed out minting id_token via ras/v3/token") from err

    id_token = extract_id_token(payload)
    if status != 200 or not id_token:
        raise RuntimeError(
            f"ras/v3/token id_token mint failed (HTTP {status}): {_response_detail(payload)}"
        )
    access_token = extract_access_token(payload)
    ban, msisdn = extract_account_identity(access_token, id_token)
    resp_user_id = payload.get("user_id") if isinstance(payload, dict) else None
    return IdTokenResult(
        id_token=id_token,
        sso_session_id=extract_sso_session(payload) or sso_session_id,
        expires_at=decode_jwt_exp(id_token),
        session_number=session_number,
        access_token=access_token,
        session_jwt=extract_session_jwt(payload),
        user_id=resp_user_id if isinstance(resp_user_id, str) and resp_user_id else user_id,
        ban=ban,
        msisdn=msisdn,
    )


def extract_nas_id_token(payload: Any) -> str | None:
    """Return ``data.idTokens[0]["id_token.direct"]`` from a ``nas/v1/app/auth`` reply.

    Note the nas response nests under ``data`` and uses camelCase ``idTokens`` (the
    ras/v3/token response uses top-level ``id_tokens``).
    """
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            tokens = data.get("idTokens")
            if isinstance(tokens, list):
                for item in tokens:
                    if isinstance(item, dict):
                        value = item.get("id_token.direct") or item.get("id_token")
                        if isinstance(value, str) and value:
                            return value
    return None


def extract_amr_status(payload: Any) -> dict[str, Any]:
    """Return ``data.amrStatus`` from a ``nas/v1/app/auth`` reply, or ``{}``.

    The gateway reports per-method authentication-method-reference results here; a
    successful software-key upgrade shows ``{"swkr": {"status": "completed"}, "swk":
    {"status": "completed"}}``. Diagnostic only — the id_token's own ``amr`` claim is
    the binding signal — but it is the field the live swk verification checks (§8b/§9).
    """
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            status = data.get("amrStatus")
            if isinstance(status, dict):
                return status
    return {}


def build_device_assertion(
    device_auth_private_key: Any,
    *,
    msisdn: str,
    user_id: str,
    device_id: str,
    client_id: str = "TWorld",
    ttl: int = NAS_ASSERTION_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Build the PS256 ``deviceAssertion`` JWT, signed by the device-auth key.

    Reproduces the T-Life capture byte-for-byte: header ``{"alg":"PS256","typ":"JWT"}``;
    claims ``iat, exp, msisdn, user_id, device_id, client_id, cnf, iss`` in that order,
    where ``cnf`` is ``base64(DER SubjectPublicKeyInfo)`` of the device-auth public key
    and ``iss`` is ``"ASDK"``. The signature is RSASSA-PSS (MGF1-SHA256, salt length 32),
    which the gateway verifies against the embedded ``cnf`` key. Done with ``cryptography``
    primitives (not PyJWT) so the PSS salt length is pinned to match the capture.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    der = device_auth_private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    cnf = base64.b64encode(der).decode("ascii")
    issued = int(now if now is not None else time.time())
    header = {"alg": "PS256", "typ": "JWT"}
    claims = {
        "iat": issued,
        "exp": issued + int(ttl),
        "msisdn": msisdn,
        "user_id": user_id,
        "device_id": device_id,
        "client_id": client_id,
        "cnf": cnf,
        "iss": "ASDK",
    }

    def _seg(obj: Any) -> str:
        return (
            base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )

    signing_input = (_seg(header) + "." + _seg(claims)).encode("ascii")
    signature = device_auth_private_key.sign(
        signing_input,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    sig_seg = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return signing_input.decode("ascii") + "." + sig_seg


async def async_nas_app_auth(
    session: Any,
    dat_base_url: str,
    *,
    dat: str,
    device_id_b64: str,
    rsa_private_key: Any,
    device_auth_private_key: Any,
    user_id: str,
    msisdn: str,
    ban: str,
    session_jwt: str,
    scope: str = DEFAULT_SCOPE,
    client_id: str = "TWorld",
    timeout: float = 15.0,
    details: dict[str, Any] | None = None,
) -> str:
    """Upgrade to the device-key-attested (``swk``) id_token the SyncUP API requires.

    Call AFTER :func:`async_mint_id_token` has bound the self-provisioned DAT to the
    session; pass that mint's ``user_id`` / ``ban`` / ``msisdn`` / ``session_jwt``.
    Authed by the DAT + the SyncUP-flavour PoP (``NAS_POP_EHTS``); returns the ``swk``
    id_token (``amr`` includes ``swk``) used as the SyncUP ``authorization`` — the raw
    ras/v3/token token (no ``swk``) is rejected 401 on the profile/dashboard calls.

    The body carries, under ``device``: ``cnf`` (our PoP public PEM, identical to the
    DAT's ``cnf``), ``deviceAuthPublicKey`` (``device_auth_private_key``'s public PEM) and
    ``deviceAssertion`` (:func:`build_device_assertion`); and under ``user``:
    ``sessionJWT`` and ``accountPicker.ban``. All inputs are byte-verified against the
    12.6.1 capture (see KNOWLEDGE_BASE §8b).

    When ``details`` is given, it is populated with the raw response for diagnostics —
    ``{"http_status", "amr_status", "payload"}`` — even on failure (the live swk
    verification reads ``amr_status`` to confirm ``swkr``/``swk`` are ``completed``).
    Production callers omit it and get just the upgraded id_token.
    """
    import aiohttp
    from cryptography.hazmat.primitives import serialization

    from .tlife_dat import pop_public_pem

    missing = [
        name
        for name, value in (
            ("user_id", user_id),
            ("msisdn", msisdn),
            ("ban", ban),
            ("session_jwt", session_jwt),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(
            "nas/v1/app/auth swk upgrade is missing required identity inputs: "
            + ", ".join(missing)
            + " (expected from the ras/v3/token mint response)"
        )

    trans_id = str(uuid.uuid4())
    device_auth_public_pem = (
        device_auth_private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode("ascii")
        .rstrip("\n")
    )
    device_assertion = build_device_assertion(
        device_auth_private_key,
        msisdn=msisdn,
        user_id=user_id,
        device_id=device_id_b64,
        client_id=client_id,
    )
    body_obj = {
        "transId": trans_id,
        "oauthParams": {
            "clientId": client_id,
            "responseType": "code",
            "redirectUri": "https://localhost",
            "scope": scope,
            "state": "false",
            "accessType": "offline",
            "channelId": client_id,
            "display": "sdk",
            "approvalPrompt": "auto",
            "responseSelection": "id_token.direct",
            "reAuth": "auto",
            "amr": NAS_AMR,
        },
        "app": {
            **NAS_APP_META,
            "activityId": str(uuid.uuid4()),
            "timestamp": str(int(time.time() * 1000)),
            "appMainCycleId": str(uuid.uuid4()),
            "appChildCycleId": str(uuid.uuid4()),
        },
        "device": {
            **NAS_DEVICE_META,
            "deviceId": device_id_b64,
            "cnf": pop_public_pem(rsa_private_key),
            "deviceAssertion": device_assertion,
            "deviceAuthPublicKey": device_auth_public_pem,
        },
        "user": {
            "sessionJWT": session_jwt,
            "accountPicker": {"ban": ban},
        },
    }
    body_str = json.dumps(body_obj, separators=(",", ":"))

    headers = _ras_headers(device_id_b64, dat, trans_id=trans_id)
    # nas authenticates the DAT as a **Bearer** token: ``authorization: "Bearer <DAT>"``
    # (``x-auth-originator`` stays the bare DAT). This is nas-specific — ras/v3/token sends
    # the bare DAT in both. Sending the bare DAT here is rejected HTTP 401 "Security-1001
    # Unauthorized" (observed live 2026-12-28); the "Bearer " prefix is verified against the
    # 12.6.1 capture. The PoP below signs over this exact ``authorization`` value.
    headers["authorization"] = "Bearer " + dat
    # Match the capture's nas request exactly: the app reports device permissions as
    # granted here (the ras calls send "false"; both are PoP-self-consistent, but nas is
    # attestation, so mirror the working request to remove any server-side variable). These
    # feed the PoP edts, so set them before signing. Forge-able app-identity values.
    headers["device-push-permission"] = "true"
    headers["device-bio-permission"] = "true"
    headers["device-location-permission"] = "true"
    headers["accept-encoding"] = "gzip"
    # nas uses the SyncUP-API PoP (base64url edts, hash:"Base64"), not the hex DatPop.
    from .pop import PopSigner

    headers["x-authorization"] = PopSigner(rsa_private_key).sign(
        "POST",
        "/" + NAS_APP_AUTH_PATH,
        headers,
        body=body_str,
        ehts_fields=list(NAS_POP_EHTS),
    )

    url = dat_base_url.rstrip("/") + "/" + NAS_APP_AUTH_PATH
    try:
        async with session.post(
            url,
            data=body_str,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise RuntimeError("Timed out upgrading id_token via nas/v1/app/auth") from err

    if details is not None:
        details["http_status"] = status
        details["amr_status"] = extract_amr_status(payload)
        details["payload"] = payload
        resp_headers = getattr(response, "headers", None) or {}
        details["response_headers"] = dict(resp_headers)

    id_token = extract_nas_id_token(payload)
    if status != 200 or not id_token:
        raise RuntimeError(
            f"nas/v1/app/auth swk upgrade failed (HTTP {status}): {_response_detail(payload)}"
        )
    return id_token


class RasLoginError(Exception):
    """Raised when a ras/v3/token password login is rejected (bad credentials)."""


def build_password_login_body(
    username: str,
    password: str,
    *,
    client_id: str = "TWorld",
    scope: str = DEFAULT_SCOPE,
    device: dict[str, Any] | None = None,
    trans_id: str | None = None,
) -> dict[str, Any]:
    """Assemble the first ``ras/v3/token`` body (username + password login).

    Mirrors the captured T-Life password-login body. ``username`` is the account
    phone number or email; the response returns the canonical ``user_id`` (a
    ``U-…`` GUID) to use for later refreshes.
    """
    return {
        "client_id": client_id,
        "password": password,
        "user_id": username,
        "login_hint": username,
        "platform": "android",
        "trans_id": trans_id or str(uuid.uuid4()),
        "isDeviceBioRegistered": "false",
        "isPushNotificationsEnabled": "false",
        "keep_me_logged_in": False,
        "isDeviceBioEnrolled": "false",
        "isDeviceBioCapable": "false",
        "web_session": False,
        "device": device or {},
        "response_selection": "id_token.direct",
        "scope": scope,
        "access_type": "offline",
        "response_type": "code",
        "approval_prompt": "auto",
        "redirect_uri": "https://localhost",
        "state": "false",
        "display": "sdk",
        "re_auth": "auto",
        "isLinkALineFlow": "false",
    }


def _response_detail(payload: Any) -> str:
    """A short, log-safe description of a ras/dat error response body."""
    if isinstance(payload, dict):
        specific = payload.get("error_description") or payload.get("error")
        if specific:
            return str(specific)
    try:
        text = json.dumps(payload)
    except (TypeError, ValueError):
        text = str(payload)
    return text[:300]


def _needs_2fa(payload: Any) -> bool:
    """True when a ras response asks for a second factor (validate_2nd_factor)."""
    if not isinstance(payload, dict):
        return False
    actions = payload.get("actions")
    if isinstance(actions, list):
        for item in actions:
            if isinstance(item, dict) and item.get("action") == "validate_2nd_factor":
                return True
    return bool(payload.get("web_view_url"))


def _extract_set_cookies(response: Any) -> dict[str, str]:
    """Return ``{name: value}`` for the cookies a response set.

    Prefers aiohttp's parsed ``response.cookies`` (a ``SimpleCookie``); falls back to
    parsing ``Set-Cookie`` header(s). Used to carry the password response's session
    cookies to a browser so the ``ams/v1/token`` MFA webview resumes this login.
    """
    out: dict[str, str] = {}
    jar = getattr(response, "cookies", None)
    if jar is not None:
        try:
            for name, morsel in jar.items():
                out[name] = getattr(morsel, "value", morsel)
        except AttributeError:
            pass
    if not out:
        headers = getattr(response, "headers", None) or {}
        raw: list[str] = []
        getall = getattr(headers, "getall", None)
        if callable(getall):
            try:
                raw = list(getall("Set-Cookie"))
            except (KeyError, TypeError):
                raw = []
        elif isinstance(headers, dict) and headers.get("Set-Cookie"):
            raw = [headers["Set-Cookie"]]
        for line in raw:
            first = line.split(";", 1)[0]
            if "=" in first:
                k, v = first.split("=", 1)
                out[k.strip()] = v.strip()
    return out


@dataclass
class RasLoginResult:
    """Outcome of the first (password) ras/v3/token call.

    Either ``id_token`` is set (no second factor needed) or ``needs_mfa`` is True and
    ``web_view_url`` points at the T-Mobile verification page the user must complete
    before the ``sso_session_id`` can be exchanged for tokens.
    """

    id_token: str | None
    sso_session_id: str | None
    user_id: str | None
    web_view_url: str | None
    needs_mfa: bool
    expires_at: float | None
    raw: dict[str, Any]
    # Populated by the ras/v3/token password grant (:func:`async_ras_token_login`),
    # the login that actually *binds* the DAT to the account (see §9 "swk gate ==
    # login wall"). ``session_jwt`` feeds the swk upgrade; ``session_number`` is the
    # ``session-id`` header for SyncUP data calls. ``async_ras_login`` (ras/v3/code)
    # leaves both None.
    session_jwt: str | None = None
    session_number: str | None = None
    # ``Set-Cookie`` name->value pairs from the password response. The ``ams/v1/token``
    # MFA webview resumes *this* login's session only if these cookies are present, so
    # a browser hand-off must inject them before opening ``web_view_url`` (see §5/§9 —
    # the hand-off gap is session-cookie continuity, not crypto). Empty dict if none.
    cookies: dict[str, str] | None = None


async def async_ras_login(
    session: Any,
    dat_base_url: str,
    *,
    username: str,
    password: str,
    dat: str,
    device_id_b64: str,
    rsa_private_key: Any,
    device_meta: dict[str, Any] | None = None,
    scope: str = DEFAULT_SCOPE,
    client_id: str = "TWorld",
    timeout: float = 15.0,
) -> RasLoginResult:
    """Do the first-factor ``ras/v3/code`` call with username + password.

    Presents ``dat`` as the bearer and signs a DatPop over the exact body. Returns
    either an id_token (no MFA) or an MFA challenge (``needs_mfa`` + ``web_view_url``
    + the pending ``sso_session_id``). Raises :class:`RasLoginError` when the server
    rejects the credentials. The password login is live-verified (HTTP 200 +
    ``web_view_url``); ``device_meta`` is accepted for API compatibility but unused
    (the ``ras/v3/code`` body carries no ``device`` object).
    """
    import aiohttp

    trans_id = str(uuid.uuid4())

    body_obj = build_password_login_body(
        username, password, client_id=client_id, scope=scope,
        device=None, trans_id=trans_id,
    )
    # The ras/v3/code body carries no device object and platform "android <release>".
    body_obj.pop("device", None)
    body_obj["platform"] = "android 13"
    body_str = json.dumps(body_obj, separators=(",", ":"))

    # SDK signPostWithPop: sign exactly these request headers + body (hex edts).
    headers = {
        "content-type": RAS_CODE_CONTENT_TYPE,
        "accept-language": "en-US",
        "x-device-id": device_id_b64,
        "authorization": dat,
    }
    headers["x-authorization"] = build_dat_pop(
        rsa_private_key, headers, body_str, ehts_fields=RAS_CODE_POP_EHTS,
    )

    url = dat_base_url.rstrip("/") + "/" + RAS_CODE_PATH
    try:
        async with session.post(
            url,
            data=body_str,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise RuntimeError("Timed out during ras/v3/code password login") from err

    id_token = extract_id_token(payload)
    needs_mfa = id_token is None and _needs_2fa(payload)
    sso = extract_sso_session(payload)
    user_id = payload.get("user_id") if isinstance(payload, dict) else None

    if status != 200 or (id_token is None and not needs_mfa):
        raise RasLoginError(
            f"T-Mobile ID login rejected (HTTP {status}): {_response_detail(payload)}"
        )

    return RasLoginResult(
        id_token=id_token,
        sso_session_id=sso,
        user_id=user_id,
        web_view_url=payload.get("web_view_url") if isinstance(payload, dict) else None,
        needs_mfa=needs_mfa,
        expires_at=decode_jwt_exp(id_token),
        raw=payload if isinstance(payload, dict) else {},
    )


async def async_ras_token_login(
    session: Any,
    dat_base_url: str,
    *,
    username: str,
    password: str,
    dat: str,
    device_id_b64: str,
    rsa_private_key: Any,
    device_meta: dict[str, Any] | None = None,
    scope: str = DEFAULT_SCOPE,
    client_id: str = "TWorld",
    timeout: float = 15.0,
) -> RasLoginResult:
    """Password first-factor via **``ras/v3/token``** — the login that authorizes the DAT.

    This is the call the real app uses (NOT ``ras/v3/code``): it presents our own
    ``dat`` as ``authorization``/``x-auth-originator`` and signs the **long** DatPop
    (``RAS_POP_EHTS``, the same app-shell header set + PoP the live-verified mint uses),
    with the flat snake_case ``device`` object whose ``device_id`` equals the DAT's
    ``usn``. On success it returns the MFA challenge (``needs_mfa`` + ``web_view_url`` +
    the pending ``sso_session_id``); completing that webview binds *this* DAT to the
    account, which is exactly what ``nas/v1/app/auth`` (swk) requires — see
    KNOWLEDGE_BASE §9 ("the swk gate is the login wall"). Raises :class:`RasLoginError`
    when the server rejects the credentials.

    Unlike :func:`async_ras_login` (``ras/v3/code``, 4-header PoP, no ``device``), this
    keeps the ``device`` object and ``platform: "android"`` and rides the full PoP, so
    the request matches the captured app password-grant byte-for-byte.
    """
    import aiohttp

    trans_id = str(uuid.uuid4())
    device = _ras_device(device_id_b64, device_meta)

    body_obj = build_password_login_body(
        username, password, client_id=client_id, scope=scope,
        device=device, trans_id=trans_id,
    )
    body_str = json.dumps(body_obj, separators=(",", ":"))

    headers = _ras_headers(device_id_b64, dat, trans_id=trans_id)
    headers["x-authorization"] = build_dat_pop(rsa_private_key, headers, body_str)

    url = dat_base_url.rstrip("/") + "/" + RAS_TOKEN_PATH
    try:
        async with session.post(
            url,
            data=body_str,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            status = response.status
            resp_headers = getattr(response, "headers", None) or {}
            session_number = resp_headers.get("session_number") or resp_headers.get(
                "session-number"
            )
            cookies = _extract_set_cookies(response)
            payload = await response.json(content_type=None)
    except TimeoutError as err:
        raise RuntimeError("Timed out during ras/v3/token password login") from err

    id_token = extract_id_token(payload)
    needs_mfa = id_token is None and _needs_2fa(payload)
    sso = extract_sso_session(payload)
    user_id = payload.get("user_id") if isinstance(payload, dict) else None

    if status != 200 or (id_token is None and not needs_mfa):
        raise RasLoginError(
            f"T-Mobile ID login rejected (HTTP {status}): {_response_detail(payload)}"
        )

    return RasLoginResult(
        id_token=id_token,
        sso_session_id=sso,
        user_id=user_id,
        web_view_url=payload.get("web_view_url") if isinstance(payload, dict) else None,
        needs_mfa=needs_mfa,
        expires_at=decode_jwt_exp(id_token),
        raw=payload if isinstance(payload, dict) else {},
        session_jwt=extract_session_jwt(payload),
        session_number=session_number,
        cookies=cookies,
    )


EUI_INIT_SESSION_PATH = "eui/v1/initSession"
EUI_SEND_OTP_PATH = "eui/v1/sendOtp"
EUI_VERIFY_OTP_PATH = "eui/v1/verifyOtp"
AMS_SDK_FORM_SUBMIT_PATH = "ams/v1/sdk-form-submit"


def new_eui_trans_id() -> str:
    """A eui ``transId``: ``<epoch_ms>_<rand>`` (matches the captured format)."""
    return f"{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"


def _eui_oauth_params(scope: str) -> dict[str, Any]:
    return {
        "redirectUri": "https://localhost",
        "scope": scope,
        "clientId": "TWorld",
        "accessType": "offline",
        "responseType": "code",
        "approvalPrompt": "auto",
        "state": "false",
        "reAuth": "auto",
        "responseSelection": "id_token.direct",
        "prompt": "select_account",
        "display": "sdk",
    }


def _eui_headers(guest_token: str, *, das_tracking_id: str) -> dict[str, str]:
    """App-shell headers for the eui calls (the first four are PoP-signed)."""
    return {
        "accept-language": "en",
        "language-pref": "en",
        "application-id": "BRASS",
        "x-das-tracking-id": das_tracking_id,
        "content-type": "application/json",
        "accept": "application/json, text/plain, */*",
        "authorization": "Bearer " + guest_token,
        "origin": "https://account.t-mobile.com",
        "referer": "https://account.t-mobile.com/",
        "x-requested-with": "com.tmobile.tuesdays",
    }


def build_eui_init_body(
    msisdn: str,
    client_pub_pem: str,
    *,
    trans_id: str,
    das_tracking_id: str,
    device_state_management_id: str,
    scope: str = DEFAULT_SCOPE,
    fp_client: str | None = None,
) -> dict[str, Any]:
    """``eui/v1/initSession`` body (``loginHint`` is the PLAINTEXT msisdn here)."""
    body = {"requirePin": True, "flow": "actions", "loginHint": msisdn}
    body.update(_eui_oauth_params(scope))
    body.update(
        {
            "deviceStateManagementId": device_state_management_id,
            "dasTrackingId": das_tracking_id,
            "fpClient": fp_client or uuid.uuid4().hex,
            "flowIndicator": "login",
            "clientPubKey": client_pub_pem,
            "loginId": None,
            "transId": trans_id,
        }
    )
    return body


def build_eui_send_otp_body(
    enc_login_hint: str,
    login_id: str,
    client_pub_pem: str,
    user_id: str,
    *,
    trans_id: str,
    das_tracking_id: str,
    device_state_management_id: str,
    scope: str = DEFAULT_SCOPE,
) -> dict[str, Any]:
    """``eui/v1/sendOtp`` body (``loginHint`` RSA-encrypted; ``loginId`` = the handle)."""
    body = {"flow": "login"}
    body.update(_eui_oauth_params(scope))
    body.update(
        {
            "deviceStateManagementId": device_state_management_id,
            "dasTrackingId": das_tracking_id,
            "flowIndicator": "login",
            "resend": "no",
            "notificationType": "sms",
            "loginHint": enc_login_hint,
            "loginId": login_id,
            "userId": user_id,
            "clientPubKey": client_pub_pem,
            "transId": trans_id,
        }
    )
    return body


def build_eui_verify_body(
    enc_pin: str,
    enc_login_hint: str,
    login_id: str,
    client_pub_pem: str,
    user_id: str,
    *,
    trans_id: str,
    das_tracking_id: str,
    device_state_management_id: str,
    scope: str = DEFAULT_SCOPE,
) -> dict[str, Any]:
    """``eui/v1/verifyOtp`` body (``verificationPin`` + ``loginHint`` RSA-encrypted)."""
    body = {
        "userId": user_id,
        "context": "authorize",
        "answerType": "temp_pin",
        "authenticatorType": "sms_pin",
        "flowIndicator": "login",
        "verificationPin": enc_pin,
        "uniqueKeyFor2FA": True,
        "setTrustedDevice": False,
        "flow": "login",
        "loginHint": enc_login_hint,
    }
    body.update(_eui_oauth_params(scope))
    body.update(
        {
            "deviceStateManagementId": device_state_management_id,
            "dasTrackingId": das_tracking_id,
            "loginId": login_id,
            "clientPubKey": client_pub_pem,
            "transId": trans_id,
        }
    )
    return body


def extract_eui_login_id(init_payload: Any) -> str | None:
    """Pull the opaque ``loginId`` handle (``actions[].smsTempPinDetails[].phNumber``)."""
    if isinstance(init_payload, dict):
        for action in init_payload.get("actions") or []:
            if isinstance(action, dict):
                for d in action.get("smsTempPinDetails") or []:
                    if isinstance(d, dict) and d.get("phNumber"):
                        return d["phNumber"]
    return None


@dataclass
class EuiOtpContext:
    """Carries the eui session across the OTP round-trip (init+send -> verify+submit)."""

    server_pub_pem: str
    login_id: str
    user_id: str
    trans_id: str
    das_tracking_id: str
    device_state_management_id: str
    iam_session_id: str | None = None
    session_number: str | None = None
    scope: str = DEFAULT_SCOPE


async def _eui_post(
    session: Any,
    url: str,
    body_obj: dict[str, Any],
    *,
    guest_token: str,
    pop_private_key: Any,
    das_tracking_id: str,
    timeout: float,
) -> tuple[int, Any]:
    import aiohttp

    body_str = json.dumps(body_obj, separators=(",", ":"))
    headers = _eui_headers(guest_token, das_tracking_id=das_tracking_id)
    headers["x-authorization"] = build_eui_pop(pop_private_key, headers, body_str)
    async with session.post(
        url, data=body_str, headers=headers, timeout=aiohttp.ClientTimeout(total=timeout)
    ) as response:
        return response.status, await response.json(content_type=None)


EUI_AUTHENTICATE_PATH = "eui/v1/authenticate"
# Action strings the eui web login returns (from the signin bundle).
EUI_ACTION_CHOOSE_AUTH = "chooseAuth"
EUI_ACTION_CHOOSE_2FA = "chooseAuthentication"
EUI_ACTION_MSISDN_OTP_VERIFY = "msisdn_otp_verify"


def _encode_uri_component(s: str) -> str:
    """Mimic JS encodeURIComponent (the signin app URL-encodes the password first)."""
    import urllib.parse

    return urllib.parse.quote(s, safe="-_.!~*'()")


async def async_eui_init_session_raw(
    session: Any,
    base_url: str,
    *,
    guest_token: str,
    pop_private_key: Any,
    client_pub_pem: str,
    msisdn: str,
    scope: str = DEFAULT_SCOPE,
    trans_id: str | None = None,
    das_tracking_id: str | None = None,
    device_state_management_id: str | None = None,
    timeout: float = 15.0,
) -> tuple[dict[str, Any], str]:
    """eui ``initSession`` returning ``(payload, das_tracking_id)`` raw.

    The **web** login (option E, KNOWLEDGE_BASE §"shared-key") returns
    ``action:"chooseAuth", authMethods:["login"]`` + ``serverPubKey`` — proceed with
    :func:`async_eui_authenticate`. (The native/trusted path instead returns
    ``actions[].smsTempPinDetails``; :func:`async_eui_request_otp` handles that one.)
    """
    das = das_tracking_id or f"das-{uuid.uuid4()}"
    body = build_eui_init_body(
        msisdn, client_pub_pem,
        trans_id=trans_id or new_eui_trans_id(),
        das_tracking_id=das,
        device_state_management_id=device_state_management_id or str(uuid.uuid4()),
        scope=scope,
    )
    status, payload = await _eui_post(
        session, base_url.rstrip("/") + "/" + EUI_INIT_SESSION_PATH, body,
        guest_token=guest_token, pop_private_key=pop_private_key,
        das_tracking_id=das, timeout=timeout,
    )
    if status != 200 or not isinstance(payload, dict):
        raise RuntimeError(f"eui initSession failed (HTTP {status}): {_response_detail(payload)}")
    return payload, das


def build_eui_authenticate_body(
    username: str,
    enc_password: str,
    *,
    scope: str = DEFAULT_SCOPE,
    trans_id: str | None = None,
) -> dict[str, Any]:
    """``eui/v1/authenticate`` body (the web-login password step).

    ``buildAuthRequest`` in the signin bundle = the (camelCase) OAuth ``authParams`` +
    ``loginId`` (the username), ``password`` (RSA-encrypted ``encodeURIComponent(pw)``),
    and ``flowIndicator:"LOGIN"``.
    """
    body = _eui_oauth_params(scope)
    body.update({"loginId": username, "password": enc_password, "flowIndicator": "LOGIN"})
    if trans_id:
        body["transId"] = trans_id
    return body


async def async_eui_authenticate(
    session: Any,
    base_url: str,
    *,
    guest_token: str,
    pop_private_key: Any,
    server_pub_pem: str,
    username: str,
    password: str,
    scope: str = DEFAULT_SCOPE,
    trans_id: str | None = None,
    das_tracking_id: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Submit the password to the eui web login; returns the next-step payload (its
    ``action`` is ``msisdn_otp_verify`` when the SMS was auto-sent, or
    ``chooseAuthentication`` when the 2FA method must be picked)."""
    das = das_tracking_id or f"das-{uuid.uuid4()}"
    body = build_eui_authenticate_body(
        username, rsa_pkcs1v15_encrypt(_encode_uri_component(password), server_pub_pem),
        scope=scope, trans_id=trans_id,
    )
    status, payload = await _eui_post(
        session, base_url.rstrip("/") + "/" + EUI_AUTHENTICATE_PATH, body,
        guest_token=guest_token, pop_private_key=pop_private_key,
        das_tracking_id=das, timeout=timeout,
    )
    if status != 200 or not isinstance(payload, dict):
        raise RuntimeError(f"eui authenticate failed (HTTP {status}): {_response_detail(payload)}")
    return payload


def build_eui_web_verify_body(
    username: str,
    enc_pin: str,
    *,
    authenticator_type: str = "sms_pin",
    scope: str = DEFAULT_SCOPE,
) -> dict[str, Any]:
    """Web-login ``eui/v1/verifyOtp`` body (keys off ``userId`` = the username; no
    encrypted phone handle). ``authenticator_type`` is ``sms_pin`` for SMS (from the
    capture); the bundle's email default is ``email_otp_verify``."""
    body = {
        "context": "authorize",
        "answerType": "temp_pin",
        "authenticatorType": authenticator_type,
        "verificationPin": enc_pin,
        "uniqueKeyFor2FA": True,
        "userId": username,
        "flowIndicator": "prospect",
    }
    body.update(_eui_oauth_params(scope))
    return body


async def async_eui_web_verify_otp(
    session: Any,
    base_url: str,
    *,
    guest_token: str,
    pop_private_key: Any,
    server_pub_pem: str,
    username: str,
    otp: str,
    authenticator_type: str = "sms_pin",
    scope: str = DEFAULT_SCOPE,
    das_tracking_id: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Verify the SMS code in the eui **web** login; returns the verify payload
    (``accessToken`` …) to drive :func:`async_eui_sdk_form_submit`."""
    das = das_tracking_id or f"das-{uuid.uuid4()}"
    body = build_eui_web_verify_body(
        username, rsa_pkcs1v15_encrypt(otp, server_pub_pem),
        authenticator_type=authenticator_type, scope=scope,
    )
    status, payload = await _eui_post(
        session, base_url.rstrip("/") + "/" + EUI_VERIFY_OTP_PATH, body,
        guest_token=guest_token, pop_private_key=pop_private_key,
        das_tracking_id=das, timeout=timeout,
    )
    if status != 200 or not isinstance(payload, dict) or not payload.get("accessToken"):
        raise RuntimeError(f"eui web verifyOtp failed (HTTP {status}): {_response_detail(payload)}")
    return payload


async def async_eui_request_otp(
    session: Any,
    base_url: str,
    *,
    guest_token: str,
    pop_private_key: Any,
    client_pub_pem: str,
    msisdn: str,
    user_id: str,
    server_pub_key_for_encrypt: str | None = None,
    scope: str = DEFAULT_SCOPE,
    trans_id: str | None = None,
    das_tracking_id: str | None = None,
    device_state_management_id: str | None = None,
    timeout: float = 15.0,
) -> EuiOtpContext:
    """Run ``eui/v1/initSession`` then ``eui/v1/sendOtp`` (triggers the SMS).

    Returns the :class:`EuiOtpContext` needed to finish with :func:`async_eui_submit_otp`.
    The ``loginHint`` is plaintext on initSession and RSA-encrypted (with the session
    ``serverPubKey``) on sendOtp; ``loginId`` is the opaque handle initSession returns.
    """
    trans_id = trans_id or new_eui_trans_id()
    das_tracking_id = das_tracking_id or f"das-{uuid.uuid4()}"
    device_state_management_id = device_state_management_id or str(uuid.uuid4())

    init_body = build_eui_init_body(
        msisdn,
        client_pub_pem,
        trans_id=trans_id,
        das_tracking_id=das_tracking_id,
        device_state_management_id=device_state_management_id,
        scope=scope,
    )
    status, init = await _eui_post(
        session,
        base_url.rstrip("/") + "/" + EUI_INIT_SESSION_PATH,
        init_body,
        guest_token=guest_token,
        pop_private_key=pop_private_key,
        das_tracking_id=das_tracking_id,
        timeout=timeout,
    )
    if status != 200 or not isinstance(init, dict):
        raise RuntimeError(f"eui initSession failed (HTTP {status}): {_response_detail(init)}")
    server_pub = init.get("serverPubKey") or server_pub_key_for_encrypt
    login_id = extract_eui_login_id(init)
    if not server_pub or not login_id:
        raise RuntimeError("eui initSession missing serverPubKey/loginId")

    ctx = EuiOtpContext(
        server_pub_pem=server_pub,
        login_id=login_id,
        user_id=init.get("userId") or user_id,
        trans_id=trans_id,
        das_tracking_id=das_tracking_id,
        device_state_management_id=device_state_management_id,
        iam_session_id=init.get("iamSessionId"),
        session_number=init.get("sessionNumber"),
        scope=scope,
    )

    send_body = build_eui_send_otp_body(
        rsa_pkcs1v15_encrypt(msisdn, ctx.server_pub_pem),
        ctx.login_id,
        client_pub_pem,
        ctx.user_id,
        trans_id=trans_id,
        das_tracking_id=das_tracking_id,
        device_state_management_id=device_state_management_id,
        scope=scope,
    )
    status, _ = await _eui_post(
        session,
        base_url.rstrip("/") + "/" + EUI_SEND_OTP_PATH,
        send_body,
        guest_token=guest_token,
        pop_private_key=pop_private_key,
        das_tracking_id=das_tracking_id,
        timeout=timeout,
    )
    if status != 200:
        raise RuntimeError(f"eui sendOtp failed (HTTP {status})")
    return ctx


async def async_eui_verify_otp(
    session: Any,
    base_url: str,
    *,
    ctx: EuiOtpContext,
    otp: str,
    msisdn: str,
    guest_token: str,
    pop_private_key: Any,
    client_pub_pem: str,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run ``eui/v1/verifyOtp`` with the owner's SMS code; returns the verify response
    (``accessToken``/``scope``/``expiryDate``/``tmobileid``/``userId``) used to drive
    ``ams/v1/sdk-form-submit`` (see KNOWLEDGE_BASE — that final hop's PoP body is the one
    remaining unknown; derive it there)."""
    verify_body = build_eui_verify_body(
        rsa_pkcs1v15_encrypt(otp, ctx.server_pub_pem),
        rsa_pkcs1v15_encrypt(msisdn, ctx.server_pub_pem),
        ctx.login_id,
        client_pub_pem,
        ctx.user_id,
        trans_id=ctx.trans_id,
        das_tracking_id=ctx.das_tracking_id,
        device_state_management_id=ctx.device_state_management_id,
        scope=ctx.scope,
    )
    status, payload = await _eui_post(
        session,
        base_url.rstrip("/") + "/" + EUI_VERIFY_OTP_PATH,
        verify_body,
        guest_token=guest_token,
        pop_private_key=pop_private_key,
        das_tracking_id=ctx.das_tracking_id,
        timeout=timeout,
    )
    if status != 200 or not isinstance(payload, dict) or not payload.get("accessToken"):
        raise RuntimeError(f"eui verifyOtp failed (HTTP {status}): {_response_detail(payload)}")
    return payload


def build_sdk_form_submit_pop_body(verify_resp: dict[str, Any], *, trans_id: str) -> dict[str, str]:
    """The ``t.body`` object the sdk-form-submit PoP signs (order matters — it is
    ``JSON.stringify``-d). Excludes ``authorization``/``x-authorization``/``accept-language``
    (added to the form afterwards, not PoP-signed). Verified against the capture."""
    return {
        "accessToken": verify_resp.get("accessToken", ""),
        "scope": verify_resp.get("scope", ""),
        "expiryDate": verify_resp.get("expiryDate", ""),
        "tmobileId": verify_resp.get("tmobileid", ""),
        "userId": verify_resp.get("userId", ""),
        "redirectUri": "https://localhost",
        "state": "false",
        "transId": trans_id,
    }


def parse_sso_redirect(location: str) -> dict[str, Any]:
    """Parse the ``https://localhost?access_token=<JSON>&state=...`` sdk-form-submit
    redirect into the verified session fields (``sso_session_id``, ``access_token``,
    ``user_id`` …). The ``access_token`` query value is itself a JSON blob."""
    import urllib.parse

    q = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    out: dict[str, Any] = {}
    at = (q.get("access_token") or [None])[0]
    if at:
        try:
            blob = json.loads(at)
            if isinstance(blob, dict):
                out.update(blob)
        except (ValueError, TypeError):
            out["access_token"] = at
    for k in ("sso_session_id", "user_id", "state", "code"):
        if k in q and k not in out:
            out[k] = q[k][0]
    return out


async def async_eui_sdk_form_submit(
    session: Any,
    base_url: str,
    *,
    verify_resp: dict[str, Any],
    trans_id: str,
    pop_private_key: Any,
    guest_token: str,
    accept_language: str = "en",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Final MFA hop: POST ``ams/v1/sdk-form-submit`` and parse its 302 to
    ``https://localhost?...`` into the verified session (``sso_session_id`` bound to our
    DAT). The PoP signs ``accept-language`` + ``JSON.stringify(body object)``; the form
    adds ``authorization`` (guest bearer), ``x-authorization`` and ``accept-language``.
    """
    import aiohttp

    pop_body = build_sdk_form_submit_pop_body(verify_resp, trans_id=trans_id)
    pop_body_str = json.dumps(pop_body, separators=(",", ":"))
    pop = build_eui_pop(
        pop_private_key,
        {"accept-language": accept_language},
        pop_body_str,
        ehts_fields=SDK_FORM_SUBMIT_POP_EHTS,
    )
    form = dict(pop_body)
    form["authorization"] = "Bearer " + guest_token
    form["x-authorization"] = pop
    form["accept-language"] = accept_language

    url = base_url.rstrip("/") + "/" + AMS_SDK_FORM_SUBMIT_PATH
    async with session.post(
        url,
        data=form,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "accept-language": accept_language,
            "x-requested-with": "com.tmobile.tuesdays",
            "origin": "https://account.t-mobile.com",
        },
        allow_redirects=False,
        timeout=aiohttp.ClientTimeout(total=timeout),
    ) as response:
        status = response.status
        resp_headers = getattr(response, "headers", None) or {}
        location = resp_headers.get("location") or resp_headers.get("Location") or ""

    verified = parse_sso_redirect(location)
    if not verified.get("sso_session_id"):
        raise RuntimeError(
            f"sdk-form-submit did not yield an sso_session_id (HTTP {status}); "
            f"redirect parsed keys: {sorted(verified)}"
        )
    return verified


async def refresh_via_sso(
    session: Any,
    dat_base_url: str,
    body: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Call ``ras/v3/token`` with a prepared body/headers and return the raw JSON.

    Low-level escape hatch; prefer :func:`async_mint_id_token`, which builds the
    DatPop and extracts ``id_tokens[0]["id_token.direct"]`` (the API credential).
    ``headers`` must already carry the DAT (``authorization``/``x-auth-originator``)
    and a valid ``x-authorization`` DatPop.
    """
    try:
        import aiohttp
    except ImportError as err:  # pragma: no cover
        raise RuntimeError("refresh_via_sso requires aiohttp") from err

    url = dat_base_url.rstrip("/") + "/" + RAS_TOKEN_PATH
    async with session.post(
        url,
        json=body,
        headers={"content-type": "application/json; charset=utf-8", **headers},
        timeout=aiohttp.ClientTimeout(total=timeout),
    ) as response:
        payload = await response.json(content_type=None)
    if not isinstance(payload, dict):
        raise ValueError("ras/v3/token returned a non-object response")
    return payload
