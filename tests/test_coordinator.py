"""Tests for SyncUpDriveCoordinator, entry setup/unload, persistence, diagnostics."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import timedelta

import pytest
from homeassistant.components.diagnostics import REDACTED
from homeassistant.config_entries import ConfigEntry
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import UpdateFailed

from custom_components.syncup_drive import async_setup_entry, async_unload_entry
from custom_components.syncup_drive.api import (
    SyncUpDriveAuthError,
    SyncUpDriveConnectionError,
)
from custom_components.syncup_drive.const import (
    AUTH_TLIFE_POP,
    CONF_AUTH_MODE,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_MODE,
    CONF_POP_PRIVATE_KEY,
    CONF_REDACT_COORDINATES,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    DOMAIN,
    MODE_TLIFE_API,
    SERVICE_REFRESH,
)
from custom_components.syncup_drive.coordinator import SyncUpDriveCoordinator
from custom_components.syncup_drive.diagnostics import async_get_config_entry_diagnostics
from custom_components.syncup_drive.models import VehicleLocation, VehicleState


def _future_jwt() -> str:
    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'RS256'})}.{seg({'exp': 9999999999})}.sig"


class TestCoordinator:
    def test_tlife_api_error_translation(self, hass) -> None:
        class _AuthFailClient:
            async def async_fetch_vehicles(self):
                raise SyncUpDriveAuthError("expired")

        class _ConnFailClient:
            async def async_fetch_vehicles(self):
                raise SyncUpDriveConnectionError("offline")

        entry = ConfigEntry(entry_id="e_api", data={CONF_MODE: MODE_TLIFE_API})
        c_auth = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=MODE_TLIFE_API,
            api_client=_AuthFailClient(),  # type: ignore[arg-type]
            update_interval=timedelta(seconds=60),
        )
        with pytest.raises(ConfigEntryAuthFailed):
            asyncio.run(c_auth.async_refresh())

        c_conn = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=MODE_TLIFE_API,
            api_client=_ConnFailClient(),  # type: ignore[arg-type]
            update_interval=timedelta(seconds=60),
        )
        with pytest.raises(UpdateFailed):
            asyncio.run(c_conn.async_refresh())

    def test_persist_tokens_updates_config_entry(self, hass) -> None:
        entry = ConfigEntry(
            entry_id="e_tok", data={CONF_MODE: MODE_TLIFE_API, CONF_TOKEN: "old"}
        )
        hass.config_entries.add_entry(entry)
        coord = SyncUpDriveCoordinator(hass, entry, mode=MODE_TLIFE_API)
        asyncio.run(coord.async_persist_tokens("new-access", "new-refresh"))
        assert entry.data[CONF_TOKEN] == "new-access"
        assert len(hass.config_entries.updated) == 1

    def test_persist_auth_maps_and_updates_entry(self, hass) -> None:
        entry = ConfigEntry(entry_id="e_auth", data={CONF_MODE: MODE_TLIFE_API})
        hass.config_entries.add_entry(entry)
        coord = SyncUpDriveCoordinator(hass, entry, mode=MODE_TLIFE_API)
        asyncio.run(
            coord.async_persist_auth(
                {
                    "token": "id-tok",
                    "sso_session_id": "rolled",
                    "dat": "the-dat",
                    "dat_device_id": "dev-id",
                    "unknown_key": "ignored",
                }
            )
        )
        assert entry.data[CONF_TOKEN] == "id-tok"
        assert entry.data[CONF_SSO_SESSION_ID] == "rolled"
        assert entry.data[CONF_DAT] == "the-dat"
        assert entry.data[CONF_DAT_DEVICE_ID] == "dev-id"
        assert "unknown_key" not in entry.data

    def test_setup_registers_refresh_service_and_unload_cleans_up(
        self, hass, fake_session_cls, fake_response_cls
    ) -> None:
        from custom_components.syncup_drive.pop import PopSigner

        # Valid (non-expired) token + a PoP key, and no sso/user_id so the manager
        # does not attempt a headless refresh. The first poll makes two POSTs: the
        # profile bootstrap (its x-kyobi-participantkey header is absent here) and the
        # dashboard; queue an empty response for each.
        hass.data["_test_session"] = fake_session_cls(
            [
                fake_response_cls(status=200, json_data={}),  # profile bootstrap
                fake_response_cls(status=200, json_data={}),  # dashboard
            ]
        )
        entry = ConfigEntry(
            entry_id="setup_1",
            domain=DOMAIN,
            title="SyncUP DRIVE",
            data={
                CONF_MODE: MODE_TLIFE_API,
                CONF_AUTH_MODE: AUTH_TLIFE_POP,
                CONF_TOKEN: _future_jwt(),
                CONF_POP_PRIVATE_KEY: PopSigner.generate().private_pem(),
            },
        )
        hass.config_entries.add_entry(entry)

        assert asyncio.run(async_setup_entry(hass, entry)) is True
        assert hass.services.has_service(DOMAIN, SERVICE_REFRESH)
        assert entry.runtime_data.data == {}

        assert asyncio.run(async_unload_entry(hass, entry)) is True
        assert not hass.services.has_service(DOMAIN, SERVICE_REFRESH)

    def test_diagnostics_redacts_secrets_and_coordinates(self, hass) -> None:
        entry = ConfigEntry(
            entry_id="diag_1",
            domain=DOMAIN,
            title="Diag",
            data={
                CONF_MODE: MODE_TLIFE_API,
                CONF_TOKEN: "sekrit-token",
                CONF_POP_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----x",
                CONF_SSO_SESSION_ID: "sso-xyz",
                CONF_REDACT_COORDINATES: True,
            },
        )
        coord = SyncUpDriveCoordinator(hass, entry, mode=MODE_TLIFE_API)
        coord.data = {
            "v1": VehicleState(
                vehicle_id="v1",
                name="Car One",
                vin="SENSITIVEVIN123",
                device_id="dev-999",
                location=VehicleLocation(
                    latitude=37.7749, longitude=-122.4194, address="123 Secret St"
                ),
            )
        }
        entry.runtime_data = coord

        diag = asyncio.run(async_get_config_entry_diagnostics(hass, entry))
        assert diag["entry"]["data"][CONF_TOKEN] == REDACTED
        assert diag["entry"]["data"][CONF_POP_PRIVATE_KEY] == REDACTED
        assert diag["entry"]["data"][CONF_SSO_SESSION_ID] == REDACTED
        v1 = diag["vehicles"]["v1"]
        assert v1["vin"] == REDACTED
        assert v1["device_id"] == REDACTED
        assert v1["location"]["latitude"] == REDACTED
        assert v1["location"]["address"] == REDACTED
        assert diag["privacy"]["coordinates_redacted"] is True

        entry.options = {CONF_REDACT_COORDINATES: False}
        diag2 = asyncio.run(async_get_config_entry_diagnostics(hass, entry))
        assert diag2["vehicles"]["v1"]["location"]["latitude"] == 37.7749
        assert diag2["vehicles"]["v1"]["vin"] == REDACTED
        assert diag2["privacy"]["coordinates_redacted"] is False
