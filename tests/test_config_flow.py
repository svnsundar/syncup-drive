"""Tests for the self-guided SyncUpDriveConfigFlow and options flow.

The flow's live T-Mobile calls (DAT self-provision, password login, id_token mint)
are monkeypatched; these tests exercise the step/branch logic, error mapping, and
the stored entry data — not the network.
"""

from __future__ import annotations

import asyncio
import json
import urllib.parse
from types import SimpleNamespace

from homeassistant.config_entries import ConfigEntry

from custom_components.syncup_drive import config_flow as cf
from custom_components.syncup_drive.config_flow import (
    CONF_PASSWORD,
    CONF_REDIRECT_URL,
    CONF_USERNAME,
    SyncUpDriveConfigFlow,
    SyncUpDriveOptionsFlow,
    _encode_signin_url,
    _extract_session_from_redirect,
)
from custom_components.syncup_drive.const import (
    AUTH_TLIFE_POP,
    AUTH_TLIFE_RELAY,
    CONF_AUTH_MODE,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DH_PRIVATE_KEY,
    CONF_MODE,
    CONF_POP_PRIVATE_KEY,
    CONF_REDACT_COORDINATES,
    CONF_RELAY_STRATEGY,
    CONF_RELAY_URL,
    CONF_SCAN_INTERVAL,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    MODE_TLIFE_API,
    RELAY_STRATEGY_DATA,
)
from custom_components.syncup_drive.tlife_auth import (
    IdTokenResult,
    RasLoginError,
    RasLoginResult,
)
from custom_components.syncup_drive.tlife_dat import DatProvisionError


def _make_flow(hass) -> SyncUpDriveConfigFlow:
    flow = SyncUpDriveConfigFlow()
    flow.hass = hass
    return flow


def _redirect_url(*, sso: str, user_id: str) -> str:
    """Build a browser-login redirect like T-Mobile returns to https://localhost."""
    payload = json.dumps(
        {"access_token": "<at>", "sso_session_id": sso, "user_id": user_id}
    )
    return f"https://localhost?access_token={urllib.parse.quote(payload)}&state=false"


def test_encode_signin_url_percent_encodes_spaces():
    raw = (
        "https://account.t-mobile.com/ams/v1/token?redirect_uri=https://localhost"
        "&scope=TMO_ID_profile extended_lines openid&client_id=TWorld"
    )
    enc = _encode_signin_url(raw)
    assert " " not in enc
    assert "scope=TMO_ID_profile%20extended_lines%20openid" in enc
    # The rest of the URL is left exactly as T-Mobile returned it.
    assert enc.startswith("https://account.t-mobile.com/ams/v1/token?redirect_uri=https://localhost")
    assert enc.endswith("&client_id=TWorld")
    assert _encode_signin_url("") == ""


def test_extract_session_from_redirect():
    url = _redirect_url(sso="SSO123", user_id="uid:U-905")
    assert _extract_session_from_redirect(url) == ("SSO123", "U-905")
    # Accepts the bare query string and the raw JSON too.
    assert _extract_session_from_redirect(url.split("?", 1)[1]) == ("SSO123", "U-905")
    assert _extract_session_from_redirect(
        json.dumps({"sso_session_id": "S", "user_id": "U-1"})
    ) == ("S", "U-1")
    # Rejects junk / missing fields.
    assert _extract_session_from_redirect("https://example.com/x") is None
    assert _extract_session_from_redirect("") is None
    assert _extract_session_from_redirect(
        json.dumps({"access_token": "x"})
    ) is None


def _patch_provision(monkeypatch) -> None:
    async def _fake_provision(session, base, key_material, **kwargs):
        return SimpleNamespace(dat="the-dat", device_id_b64="dev-id", dat_pk="DATPK")

    monkeypatch.setattr(cf, "self_provision_dat", _fake_provision)


def _patch_login(monkeypatch, result: RasLoginResult | Exception) -> None:
    async def _fake_login(session, base, **kwargs):
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(cf, "async_ras_login", _fake_login)


def _patch_nas(monkeypatch, token: str = "swk-tok") -> None:
    async def _fake_nas(session, base, **kwargs):
        return token

    monkeypatch.setattr(cf, "async_nas_app_auth", _fake_nas)


class TestConfigFlow:
    def test_user_step_shows_form(self, hass) -> None:
        flow = _make_flow(hass)
        res = asyncio.run(flow.async_step_user())
        assert res["type"] == "form"
        assert res["step_id"] == "user"

    def test_missing_credentials(self, hass) -> None:
        flow = _make_flow(hass)
        res = asyncio.run(flow.async_step_user({CONF_USERNAME: "", CONF_PASSWORD: ""}))
        assert res["type"] == "form"
        assert res["errors"]["base"] == "missing_credentials"

    def test_successful_login_no_mfa_creates_entry(self, hass, monkeypatch) -> None:
        _patch_provision(monkeypatch)
        _patch_login(
            monkeypatch,
            RasLoginResult(
                id_token="id-tok",
                sso_session_id="sso-1",
                user_id="U-1",
                web_view_url=None,
                needs_mfa=False,
                expires_at=9999999999.0,
                raw={},
            ),
        )
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user(
                {CONF_USERNAME: "+15555550100", CONF_PASSWORD: "pw", CONF_SCAN_INTERVAL: 45}
            )
        )
        assert res["type"] == "create_entry"
        data = res["data"]
        assert data[CONF_MODE] == MODE_TLIFE_API
        assert data[CONF_AUTH_MODE] == AUTH_TLIFE_POP
        assert data[CONF_TOKEN] == "id-tok"
        assert data[CONF_USER_ID] == "U-1"
        assert data[CONF_SSO_SESSION_ID] == "sso-1"
        assert data[CONF_DAT] == "the-dat"
        assert data[CONF_DAT_DEVICE_ID] == "dev-id"
        assert data[CONF_SCAN_INTERVAL] == 45
        assert "BEGIN" in data[CONF_POP_PRIVATE_KEY]
        assert "BEGIN" in data[CONF_DH_PRIVATE_KEY]
        assert CONF_PASSWORD not in data  # password is never persisted

    def test_invalid_auth_maps_error(self, hass, monkeypatch) -> None:
        _patch_provision(monkeypatch)
        _patch_login(monkeypatch, RasLoginError("bad creds"))
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user({CONF_USERNAME: "u", CONF_PASSWORD: "bad"})
        )
        assert res["type"] == "form"
        assert res["step_id"] == "user"
        assert res["errors"]["base"] == "invalid_auth"

    def test_cannot_connect_when_provision_fails(self, hass, monkeypatch) -> None:
        async def _boom(*a, **k):
            raise DatProvisionError("down")

        monkeypatch.setattr(cf, "self_provision_dat", _boom)
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user({CONF_USERNAME: "u", CONF_PASSWORD: "pw"})
        )
        assert res["type"] == "form"
        assert res["errors"]["base"] == "cannot_connect"

    def test_mfa_flow_completes(self, hass, monkeypatch) -> None:
        _patch_provision(monkeypatch)
        _patch_login(
            monkeypatch,
            RasLoginResult(
                id_token=None,
                sso_session_id="pending-sso",
                user_id="U-2",
                web_view_url="https://verify.example/mfa?scope=a b c",
                needs_mfa=True,
                expires_at=None,
                raw={},
            ),
        )
        flow = _make_flow(hass)
        mfa = asyncio.run(
            flow.async_step_user({CONF_USERNAME: "u", CONF_PASSWORD: "pw"})
        )
        assert mfa["type"] == "form"
        assert mfa["step_id"] == "mfa"
        # The sign-in URL shown to the user has its scope spaces percent-encoded.
        assert mfa["description_placeholders"]["verify_url"] == (
            "https://verify.example/mfa?scope=a%20b%20c"
        )

        captured: dict = {}

        async def _fake_mint(session, base, **kwargs):
            captured.update(kwargs)
            return IdTokenResult(
                id_token="id-tok-2", sso_session_id="rolled", expires_at=9999999999.0
            )

        monkeypatch.setattr(cf, "async_mint_id_token", _fake_mint)
        _patch_nas(monkeypatch, token="swk-tok-2")
        redirect = _redirect_url(sso="verified-sso", user_id="uid:U-99")
        done = asyncio.run(flow.async_step_mfa({CONF_REDIRECT_URL: redirect}))
        assert done["type"] == "create_entry"
        # The stored token is the nas-upgraded (swk) token, not the raw mint output.
        assert done["data"][CONF_TOKEN] == "swk-tok-2"
        assert done["data"][CONF_SSO_SESSION_ID] == "rolled"
        # The verified identity from the pasted redirect is used (uid: stripped).
        assert done["data"][CONF_USER_ID] == "U-99"
        assert captured["sso_session_id"] == "verified-sso"
        assert captured["user_id"] == "U-99"

    def test_mfa_incomplete_reshows(self, hass, monkeypatch) -> None:
        _patch_provision(monkeypatch)
        _patch_login(
            monkeypatch,
            RasLoginResult(
                id_token=None,
                sso_session_id="pending-sso",
                user_id="U-3",
                web_view_url="https://verify.example/mfa",
                needs_mfa=True,
                expires_at=None,
                raw={},
            ),
        )
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_USERNAME: "u", CONF_PASSWORD: "pw"}))

        async def _mint_fail(session, base, **kwargs):
            raise RuntimeError("still pending")

        monkeypatch.setattr(cf, "async_mint_id_token", _mint_fail)
        res = asyncio.run(
            flow.async_step_mfa({CONF_REDIRECT_URL: _redirect_url(sso="s", user_id="U-3")})
        )
        assert res["type"] == "form"
        assert res["step_id"] == "mfa"
        assert res["errors"]["base"] == "mfa_incomplete"

    def test_mfa_rejects_unparseable_redirect(self, hass, monkeypatch) -> None:
        _patch_provision(monkeypatch)
        _patch_login(
            monkeypatch,
            RasLoginResult(
                id_token=None,
                sso_session_id="pending-sso",
                user_id="U-4",
                web_view_url="https://verify.example/mfa",
                needs_mfa=True,
                expires_at=None,
                raw={},
            ),
        )
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_USERNAME: "u", CONF_PASSWORD: "pw"}))
        res = asyncio.run(
            flow.async_step_mfa({CONF_REDIRECT_URL: "https://example.com/not-the-url"})
        )
        assert res["type"] == "form"
        assert res["errors"]["base"] == "invalid_redirect"

    def test_reauth_reuses_keys_and_updates_entry(self, hass, monkeypatch) -> None:
        # Existing entry with stored device keys.
        from custom_components.syncup_drive.tlife_dat import DeviceKeyMaterial

        rsa_pem, dh_pem = DeviceKeyMaterial.generate().to_pems()
        entry = ConfigEntry(
            entry_id="re_1",
            domain=DOMAIN,
            data={
                CONF_MODE: MODE_TLIFE_API,
                CONF_USERNAME: "+15555550100",
                CONF_POP_PRIVATE_KEY: rsa_pem,
                CONF_DH_PRIVATE_KEY: dh_pem,
                CONF_TOKEN: "stale",
            },
        )
        hass.config_entries.add_entry(entry)

        captured: dict = {}

        async def _fake_provision(session, base, key_material, **kwargs):
            # The reused key must match what was stored.
            captured["rsa"] = key_material.rsa_private_pem
            return SimpleNamespace(dat="new-dat", device_id_b64="dev-id", dat_pk="PK")

        monkeypatch.setattr(cf, "self_provision_dat", _fake_provision)
        _patch_login(
            monkeypatch,
            RasLoginResult(
                id_token="fresh-id",
                sso_session_id="fresh-sso",
                user_id="U-1",
                web_view_url=None,
                needs_mfa=False,
                expires_at=9999999999.0,
                raw={},
            ),
        )

        flow = _make_flow(hass)
        flow.context = {"entry_id": entry.entry_id}
        form = asyncio.run(flow.async_step_reauth(dict(entry.data)))
        assert form["step_id"] == "reauth_confirm"

        res = asyncio.run(
            flow.async_step_reauth_confirm(
                {CONF_USERNAME: "+15555550100", CONF_PASSWORD: "pw"}
            )
        )
        assert res["type"] == "abort"
        assert res["reason"] == "reauth_successful"
        assert captured["rsa"] == rsa_pem  # stored key reused (cnf stays stable)
        assert entry.data[CONF_TOKEN] == "fresh-id"
        assert entry.data[CONF_SSO_SESSION_ID] == "fresh-sso"

    def test_relay_setup_creates_entry(self, hass, monkeypatch) -> None:
        async def _reachable(session, base, **kwargs):
            return True

        monkeypatch.setattr(cf, "async_relay_reachable", _reachable)
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user(
                {
                    CONF_RELAY_URL: "http://127.0.0.1:8787",
                    CONF_RELAY_STRATEGY: RELAY_STRATEGY_DATA,
                    CONF_SCAN_INTERVAL: 90,
                }
            )
        )
        assert res["type"] == "create_entry"
        data = res["data"]
        assert data[CONF_MODE] == MODE_TLIFE_API
        assert data[CONF_AUTH_MODE] == AUTH_TLIFE_RELAY
        assert data[CONF_RELAY_URL] == "http://127.0.0.1:8787"
        assert data[CONF_RELAY_STRATEGY] == RELAY_STRATEGY_DATA
        assert data[CONF_SCAN_INTERVAL] == 90
        # A device key is generated (used for the token-strategy PoP).
        assert "BEGIN" in data[CONF_POP_PRIVATE_KEY]
        # No T-Mobile credentials/session are stored for the relay path.
        assert CONF_SSO_SESSION_ID not in data
        assert CONF_PASSWORD not in data

    def test_relay_unreachable_maps_error(self, hass, monkeypatch) -> None:
        from custom_components.syncup_drive.api import SyncUpDriveConnectionError

        async def _down(session, base, **kwargs):
            raise SyncUpDriveConnectionError("refused")

        monkeypatch.setattr(cf, "async_relay_reachable", _down)
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user({CONF_RELAY_URL: "http://127.0.0.1:9999"})
        )
        assert res["type"] == "form"
        assert res["step_id"] == "user"
        assert res["errors"]["base"] == "relay_unreachable"

    def test_relay_bad_secret_maps_error(self, hass, monkeypatch) -> None:
        from custom_components.syncup_drive.api import SyncUpDriveAuthError

        async def _forbidden(session, base, **kwargs):
            raise SyncUpDriveAuthError("forbidden")

        monkeypatch.setattr(cf, "async_relay_reachable", _forbidden)
        flow = _make_flow(hass)
        res = asyncio.run(
            flow.async_step_user(
                {CONF_RELAY_URL: "http://127.0.0.1:8787", "relay_auth_token": "wrong"}
            )
        )
        assert res["type"] == "form"
        assert res["errors"]["base"] == "relay_auth"

    def test_options_flow(self, hass) -> None:
        entry = ConfigEntry(entry_id="o1", data={CONF_MODE: MODE_TLIFE_API})
        opt = SyncUpDriveOptionsFlow()
        opt.config_entry = entry
        opt.hass = hass
        form = asyncio.run(opt.async_step_init())
        assert form["type"] == "form"
        saved = asyncio.run(
            opt.async_step_init({CONF_SCAN_INTERVAL: 120, CONF_REDACT_COORDINATES: False})
        )
        assert saved["type"] == "create_entry"
        assert saved["data"][CONF_SCAN_INTERVAL] == 120
        assert saved["data"][CONF_REDACT_COORDINATES] is False
