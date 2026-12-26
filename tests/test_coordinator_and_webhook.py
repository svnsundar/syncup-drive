"""Tests for SyncUpDriveCoordinator, webhook handling, services, persistence, and diagnostics."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from aiohttp import web
from homeassistant.components import webhook
from homeassistant.components.diagnostics import REDACTED
from homeassistant.config_entries import ConfigEntry
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import UpdateFailed

from custom_components.syncup_drive import (
    async_setup_entry,
    async_unload_entry,
)
from custom_components.syncup_drive.api import (
    DemoVehicleClient,
    SyncUpDriveAuthError,
    SyncUpDriveConnectionError,
)
from custom_components.syncup_drive.const import (
    CONF_DEMO_SIMULATE,
    CONF_MODE,
    CONF_REDACT_COORDINATES,
    CONF_SCAN_INTERVAL,
    CONF_TOKEN,
    CONF_WEBHOOK_ID,
    CONF_WEBHOOK_SECRET,
    DOMAIN,
    MODE_DEMO,
    MODE_TLIFE_API,
    MODE_WEBHOOK,
    SERVICE_REFRESH,
    SERVICE_UPDATE_VEHICLE_STATE,
    STORAGE_KEY_PREFIX,
    STORAGE_VERSION,
)
from custom_components.syncup_drive.coordinator import SyncUpDriveCoordinator
from custom_components.syncup_drive.diagnostics import async_get_config_entry_diagnostics


class TestCoordinator:
    def test_demo_refresh_and_webhook_partial_merge(self, hass) -> None:
        entry = ConfigEntry(entry_id="e1", data={CONF_MODE: MODE_DEMO})
        store = Store(hass, STORAGE_VERSION, f"{STORAGE_KEY_PREFIX}.e1")
        coord = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=MODE_WEBHOOK,
            store=store,
            webhook_id="wh-1",
        )
        notified = 0

        def _listener() -> None:
            nonlocal notified
            notified += 1

        coord.async_add_listener(_listener)

        # First nested push creates vehicle
        asyncio.run(
            coord.async_apply_webhook_payload(
                {
                    "vehicle_id": "car_1",
                    "name": "Daily Driver",
                    "vin": "VIN0001",
                    "location": {"latitude": 37.77, "longitude": -122.41, "address": "Home"},
                    "fuel_level_pct": 80.0,
                    "battery_voltage": 12.6,
                    "odometer_miles": 15000.0,
                    "dtcs": [{"code": "P0420", "description": "Catalyst"}],
                }
            )
        )
        assert notified == 1
        assert "car_1" in coord.data

        # Second partial flat push preserves prior fields
        asyncio.run(
            coord.async_apply_webhook_payload(
                {
                    "vehicle_id": "car_1",
                    "battery": 11.8,
                    "low_battery": True,
                }
            )
        )
        car = coord.data["car_1"]
        assert car.name == "Daily Driver"
        assert car.fuel_level_pct == 80.0
        assert car.odometer_miles == 15000.0
        assert car.battery_voltage == 11.8
        assert car.low_battery is True
        assert car.location is not None and car.location.latitude == 37.77
        assert len(car.dtcs) == 1

        # Batch push discovers a new vehicle
        asyncio.run(
            coord.async_apply_webhook_payload(
                {"vehicles": [{"vehicle_id": "car_2", "name": "Truck", "fuel": 40}]}
            )
        )
        assert set(coord.data.keys()) == {"car_1", "car_2"}
        assert coord.data["car_2"].fuel_level_pct == 40.0

        # Persistence reload restores both vehicles
        coord2 = SyncUpDriveCoordinator(
            hass, entry, mode=MODE_WEBHOOK, store=store, webhook_id="wh-1"
        )
        restored = asyncio.run(coord2.async_load_stored_state())
        assert set(restored.keys()) == {"car_1", "car_2"}
        assert restored["car_1"].name == "Daily Driver"
        assert restored["car_1"].battery_voltage == 11.8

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
        entry = ConfigEntry(entry_id="e_tok", data={CONF_MODE: MODE_TLIFE_API, CONF_TOKEN: "old"})
        hass.config_entries.add_entry(entry)
        coord = SyncUpDriveCoordinator(hass, entry, mode=MODE_TLIFE_API)
        asyncio.run(coord.async_persist_tokens("new-access", "new-refresh"))
        assert entry.data[CONF_TOKEN] == "new-access"
        assert len(hass.config_entries.updated) == 1

    def test_demo_coordinator_setup_services_and_unload(self, hass) -> None:
        entry = ConfigEntry(
            entry_id="demo_1",
            domain=DOMAIN,
            title="Demo Entry",
            data={CONF_MODE: MODE_DEMO, CONF_DEMO_SIMULATE: False, CONF_SCAN_INTERVAL: 60},
        )
        hass.config_entries.add_entry(entry)
        assert asyncio.run(async_setup_entry(hass, entry)) is True
        assert hass.services.has_service(DOMAIN, SERVICE_UPDATE_VEHICLE_STATE)
        assert hass.services.has_service(DOMAIN, SERVICE_REFRESH)
        assert len(entry.runtime_data.data) == 2

        # Service pushes new telemetry
        asyncio.run(
            hass.services.async_call(
                DOMAIN,
                SERVICE_UPDATE_VEHICLE_STATE,
                {"vehicle_id": "tasker_car", "name": "Tasker Car", "low_battery": True},
            )
        )
        assert "tasker_car" in entry.runtime_data.data
        assert entry.runtime_data.data["tasker_car"].low_battery is True

        # Unload cleans up services when last entry is unloaded
        assert asyncio.run(async_unload_entry(hass, entry)) is True
        assert not hass.services.has_service(DOMAIN, SERVICE_UPDATE_VEHICLE_STATE)
        assert not hass.services.has_service(DOMAIN, SERVICE_REFRESH)

    def test_webhook_setup_secret_verification_and_diagnostics(self, hass) -> None:
        entry = ConfigEntry(
            entry_id="wh_entry",
            domain=DOMAIN,
            title="Webhook Entry",
            data={
                CONF_MODE: MODE_WEBHOOK,
                CONF_WEBHOOK_ID: "my_secret_wh",
                CONF_WEBHOOK_SECRET: "s3cr3t",
                CONF_REDACT_COORDINATES: True,
            },
        )
        hass.config_entries.add_entry(entry)
        assert asyncio.run(async_setup_entry(hass, entry)) is True
        assert "my_secret_wh" in webhook._registered

        handler = webhook._registered["my_secret_wh"]["handler"]

        # Reject missing secret
        bad_resp = asyncio.run(
            handler(hass, "my_secret_wh", web.Request({"vehicle_id": "v1"}))
        )
        assert bad_resp.status == 401

        # Reject invalid JSON
        json_err_resp = asyncio.run(
            handler(
                hass,
                "my_secret_wh",
                web.Request(
                    headers={"X-Webhook-Secret": "s3cr3t"},
                    json_error=ValueError("bad"),
                ),
            )
        )
        assert json_err_resp.status == 400

        # Accept valid header secret
        ok_resp = asyncio.run(
            handler(
                hass,
                "my_secret_wh",
                web.Request(
                    {
                        "vehicle_id": "v1",
                        "vin": "SENSITIVEVIN123",
                        "device_id": "dev-999",
                        "latitude": 37.7749,
                        "longitude": -122.4194,
                        "address": "123 Secret St",
                    },
                    headers={"X-Webhook-Secret": "s3cr3t"},
                ),
            )
        )
        assert ok_resp.status == 200
        assert "v1" in entry.runtime_data.data

        # Diagnostics redact secrets, webhook_id, VIN, device_id, and coordinates
        diag = asyncio.run(async_get_config_entry_diagnostics(hass, entry))
        assert diag["entry"]["data"][CONF_WEBHOOK_SECRET] == REDACTED
        assert diag["entry"]["data"][CONF_WEBHOOK_ID] == REDACTED
        v1 = diag["vehicles"]["v1"]
        assert v1["vin"] == REDACTED
        assert v1["device_id"] == REDACTED
        assert v1["location"]["latitude"] == REDACTED
        assert v1["location"]["longitude"] == REDACTED
        assert v1["location"]["address"] == REDACTED
        assert diag["privacy"]["coordinates_redacted"] is True

        # Unredact coordinates option respected
        entry.options = {CONF_REDACT_COORDINATES: False}
        diag2 = asyncio.run(async_get_config_entry_diagnostics(hass, entry))
        assert diag2["vehicles"]["v1"]["location"]["latitude"] == 37.7749
        assert diag2["vehicles"]["v1"]["vin"] == REDACTED
        assert diag2["privacy"]["coordinates_redacted"] is False

    def test_demo_client_direct(self, hass) -> None:
        entry = ConfigEntry(entry_id="d2", data={CONF_MODE: MODE_DEMO})
        coord = SyncUpDriveCoordinator(
            hass, entry, mode=MODE_DEMO, demo_client=DemoVehicleClient(simulate=False)
        )
        asyncio.run(coord.async_refresh())
        assert len(coord.data) == 2
