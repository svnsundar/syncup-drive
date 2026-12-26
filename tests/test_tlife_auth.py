"""Tests for T-Life token-lifetime helpers and PoP-mode expiry handling."""

from __future__ import annotations

import base64
import json

import pytest

from custom_components.syncup_drive.auth import AuthConfig, SyncUpDriveAuthManager
from custom_components.syncup_drive.const import AUTH_TLIFE_POP
from custom_components.syncup_drive.tlife_auth import (
    build_sso_refresh_body,
    decode_jwt_exp,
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
