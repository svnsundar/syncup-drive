"""Tests for SyncUpDriveConfigFlow and SyncUpDriveOptionsFlow."""

from __future__ import annotations

import asyncio
import json

from homeassistant.config_entries import ConfigEntry

from custom_components.syncup_drive.api import SyncUpDriveAuthError, SyncUpDriveConnectionError
from custom_components.syncup_drive.config_flow import (
    SyncUpDriveConfigFlow,
    SyncUpDriveOptionsFlow,
)
from custom_components.syncup_drive.const import (
    AUTH_BEARER,
    AUTH_NONE,
    AUTH_OAUTH2_REFRESH,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_DEMO_SIMULATE,
    CONF_ENDPOINT_PROFILE,
    CONF_HEADERS,
    CONF_MODE,
    CONF_NAME,
    CONF_REDACT_COORDINATES,
    CONF_REFRESH_TOKEN,
    CONF_SCAN_INTERVAL,
    CONF_TOKEN,
    CONF_TOKEN_URL,
    CONF_VEHICLES_ENDPOINT,
    CONF_WEBHOOK_ID,
    CONF_WEBHOOK_SECRET,
    DEFAULT_ENDPOINT_PROFILE,
    MODE_DEMO,
    MODE_TLIFE_API,
    MODE_WEBHOOK,
)


def _make_flow(hass) -> SyncUpDriveConfigFlow:
    flow = SyncUpDriveConfigFlow()
    flow.hass = hass
    return flow


class TestConfigFlow:
    def test_demo_mode_flow(self, hass) -> None:
        flow = _make_flow(hass)
        step1 = asyncio.run(flow.async_step_user())
        assert step1["type"] == "form"
        assert step1["step_id"] == "user"

        step_demo = asyncio.run(flow.async_step_user({CONF_MODE: MODE_DEMO}))
        assert step_demo["type"] == "form"
        assert step_demo["step_id"] == "demo"

        result = asyncio.run(
            flow.async_step_demo(
                {
                    CONF_NAME: "My Demo",
                    CONF_DEMO_SIMULATE: True,
                    CONF_SCAN_INTERVAL: 30,
                    CONF_REDACT_COORDINATES: True,
                }
            )
        )
        assert result["type"] == "create_entry"
        assert result["title"] == "My Demo"
        assert result["data"][CONF_MODE] == MODE_DEMO
        assert result["data"][CONF_SCAN_INTERVAL] == 30

    def test_webhook_mode_flow_generates_id(self, hass) -> None:
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_MODE: MODE_WEBHOOK}))
        result = asyncio.run(
            flow.async_step_webhook(
                {
                    CONF_NAME: "Tasker Push",
                    CONF_WEBHOOK_ID: "",
                    CONF_WEBHOOK_SECRET: "mysecret",
                    CONF_REDACT_COORDINATES: False,
                }
            )
        )
        assert result["type"] == "create_entry"
        assert result["data"][CONF_MODE] == MODE_WEBHOOK
        assert len(result["data"][CONF_WEBHOOK_ID]) >= 16
        assert result["data"][CONF_WEBHOOK_SECRET] == "mysecret"
        assert result["data"][CONF_REDACT_COORDINATES] is False

    def test_tlife_api_validation_errors(self, hass) -> None:
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_MODE: MODE_TLIFE_API}))

        res = asyncio.run(
            flow.async_step_tlife_api(
                {
                    CONF_BASE_URL: "not-a-url",
                    CONF_HEADERS: "{bad json",
                    CONF_ENDPOINT_PROFILE: "[]",
                    CONF_AUTH_MODE: AUTH_NONE,
                }
            )
        )
        assert res["type"] == "form"
        assert res["errors"][CONF_BASE_URL] == "invalid_url"
        assert res["errors"][CONF_HEADERS] == "invalid_json"
        assert res["errors"][CONF_ENDPOINT_PROFILE] == "invalid_json"

    def test_tlife_api_bearer_flow_success_and_auth_error(self, hass, monkeypatch) -> None:
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_MODE: MODE_TLIFE_API}))
        auth_form = asyncio.run(
            flow.async_step_tlife_api(
                {
                    CONF_NAME: "My API",
                    CONF_BASE_URL: "https://api.example.invalid",
                    CONF_VEHICLES_ENDPOINT: "/v1/vehicles",
                    CONF_AUTH_MODE: AUTH_BEARER,
                    CONF_ENDPOINT_PROFILE: json.dumps(DEFAULT_ENDPOINT_PROFILE),
                }
            )
        )
        assert auth_form["type"] == "form"
        assert auth_form["step_id"] == "tlife_auth"

        # Missing token
        missing = asyncio.run(flow.async_step_tlife_auth({CONF_TOKEN: ""}))
        assert missing["errors"][CONF_TOKEN] == "missing_token"

        # Auth failure from client
        async def _fail_auth(self):
            raise SyncUpDriveAuthError("401")

        monkeypatch.setattr(
            "custom_components.syncup_drive.config_flow.SyncUpDriveApiClient.async_test_connection",
            _fail_auth,
        )
        bad = asyncio.run(flow.async_step_tlife_auth({CONF_TOKEN: "bad-tok"}))
        assert bad["type"] == "form"
        assert bad["errors"]["base"] == "invalid_auth"

        # Connection failure from client
        async def _fail_conn(self):
            raise SyncUpDriveConnectionError("down")

        monkeypatch.setattr(
            "custom_components.syncup_drive.config_flow.SyncUpDriveApiClient.async_test_connection",
            _fail_conn,
        )
        down = asyncio.run(flow.async_step_tlife_auth({CONF_TOKEN: "ok-tok"}))
        assert down["errors"]["base"] == "cannot_connect"

        # Success
        async def _ok(self):
            return {"v1": object()}

        monkeypatch.setattr(
            "custom_components.syncup_drive.config_flow.SyncUpDriveApiClient.async_test_connection",
            _ok,
        )
        ok = asyncio.run(flow.async_step_tlife_auth({CONF_TOKEN: "good-tok"}))
        assert ok["type"] == "create_entry"
        assert ok["data"][CONF_MODE] == MODE_TLIFE_API
        assert ok["data"][CONF_TOKEN] == "good-tok"

    def test_tlife_api_oauth2_validation(self, hass) -> None:
        flow = _make_flow(hass)
        asyncio.run(flow.async_step_user({CONF_MODE: MODE_TLIFE_API}))
        asyncio.run(
            flow.async_step_tlife_api(
                {
                    CONF_BASE_URL: "https://api.example.invalid",
                    CONF_AUTH_MODE: AUTH_OAUTH2_REFRESH,
                }
            )
        )
        res = asyncio.run(
            flow.async_step_tlife_auth(
                {CONF_TOKEN_URL: "bad", CONF_REFRESH_TOKEN: ""}
            )
        )
        assert res["errors"][CONF_TOKEN_URL] == "invalid_url"
        assert res["errors"][CONF_REFRESH_TOKEN] == "missing_token"

    def test_options_flow_all_modes(self, hass) -> None:
        # Demo options
        demo_entry = ConfigEntry(entry_id="d1", data={CONF_MODE: MODE_DEMO})
        opt = SyncUpDriveConfigFlow.async_get_options_flow(demo_entry)
        assert isinstance(opt, SyncUpDriveOptionsFlow)
        opt.config_entry = demo_entry
        opt.hass = hass
        form = asyncio.run(opt.async_step_init())
        assert form["type"] == "form"
        saved = asyncio.run(opt.async_step_init({CONF_SCAN_INTERVAL: 120, CONF_DEMO_SIMULATE: False}))
        assert saved["type"] == "create_entry"
        assert saved["data"][CONF_SCAN_INTERVAL] == 120

        # Webhook options
        wh_entry = ConfigEntry(entry_id="w1", data={CONF_MODE: MODE_WEBHOOK})
        opt_wh = SyncUpDriveOptionsFlow()
        opt_wh.config_entry = wh_entry
        opt_wh.hass = hass
        saved_wh = asyncio.run(opt_wh.async_step_init({CONF_WEBHOOK_SECRET: "newsec"}))
        assert saved_wh["type"] == "create_entry"

        # API options validation error
        api_entry = ConfigEntry(
            entry_id="a1",
            data={CONF_MODE: MODE_TLIFE_API, CONF_BASE_URL: "https://api.example.invalid"},
        )
        opt_api = SyncUpDriveOptionsFlow()
        opt_api.config_entry = api_entry
        opt_api.hass = hass
        err = asyncio.run(
            opt_api.async_step_init(
                {
                    CONF_BASE_URL: "bad-url",
                    CONF_HEADERS: "not-json",
                    CONF_ENDPOINT_PROFILE: "123",
                }
            )
        )
        assert err["type"] == "form"
        assert err["errors"][CONF_BASE_URL] == "invalid_url"
        assert err["errors"][CONF_HEADERS] == "invalid_json"
        assert err["errors"][CONF_ENDPOINT_PROFILE] == "invalid_json"

        ok = asyncio.run(
            opt_api.async_step_init(
                {
                    CONF_BASE_URL: "https://api.example.invalid",
                    CONF_HEADERS: '{"X-App": "1"}',
                    CONF_ENDPOINT_PROFILE: json.dumps(DEFAULT_ENDPOINT_PROFILE),
                }
            )
        )
        assert ok["type"] == "create_entry"
