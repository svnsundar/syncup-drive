"""DataUpdateCoordinator for the T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    DemoVehicleClient,
    SyncUpDriveApiClient,
    SyncUpDriveAuthError,
    SyncUpDriveError,
)
from .const import (
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_ORIGINATOR_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    DOMAIN,
    MODE_DEMO,
    MODE_TLIFE_API,
    MODE_WEBHOOK,
)
from .models import VehicleState, merge_vehicle_state, normalize_vehicle_payload

_LOGGER = logging.getLogger(__name__)

# Maps the auth manager's persist keys to config-entry data keys.
_AUTH_PERSIST_KEYS: dict[str, str] = {
    "token": CONF_TOKEN,
    "originator_token": CONF_ORIGINATOR_TOKEN,
    "sso_session_id": CONF_SSO_SESSION_ID,
    "dat": CONF_DAT,
    "dat_device_id": CONF_DAT_DEVICE_ID,
}

type SyncUpDriveConfigEntry = ConfigEntry[SyncUpDriveCoordinator]


class SyncUpDriveCoordinator(DataUpdateCoordinator[dict[str, VehicleState]]):
    """Coordinate polling, webhook pushes, and demo updates for SyncUP DRIVE."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: SyncUpDriveConfigEntry,
        *,
        mode: str,
        api_client: SyncUpDriveApiClient | None = None,
        demo_client: DemoVehicleClient | None = None,
        store: Store[dict[str, Any]] | None = None,
        webhook_id: str | None = None,
        update_interval: timedelta | None = None,
    ) -> None:
        """Initialize the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=None if mode == MODE_WEBHOOK else update_interval,
        )
        self.entry = entry
        self._mode = mode
        self._api_client = api_client
        self._demo_client = demo_client
        self._store = store
        self._webhook_id = webhook_id
        self.data = {}

    @property
    def mode(self) -> str:
        """Return the active operating mode."""
        return self._mode

    @property
    def webhook_id(self) -> str | None:
        """Return the registered webhook ID, if in webhook mode."""
        return self._webhook_id

    async def _async_update_data(self) -> dict[str, VehicleState]:
        """Fetch latest vehicle state according to the configured mode."""
        if self._mode == MODE_WEBHOOK:
            return dict(self.data) if self.data else {}

        if self._mode == MODE_DEMO:
            if self._demo_client is None:
                raise UpdateFailed("Demo client is not initialized")
            return self._demo_client.fetch_vehicles()

        if self._mode == MODE_TLIFE_API:
            if self._api_client is None:
                raise UpdateFailed("API client is not initialized")
            try:
                return await self._api_client.async_fetch_vehicles()
            except SyncUpDriveAuthError as err:
                raise ConfigEntryAuthFailed(str(err)) from err
            except SyncUpDriveError as err:
                raise UpdateFailed(str(err)) from err

        raise UpdateFailed(f"Unsupported operating mode: {self._mode}")

    async def async_load_stored_state(self) -> dict[str, VehicleState]:
        """Load persisted webhook/pushed vehicle state from Home Assistant Store."""
        if self._store is None:
            return {}
        stored = await self._store.async_load()
        if not isinstance(stored, dict):
            return {}

        raw_vehicles = stored.get("vehicles", stored)
        if not isinstance(raw_vehicles, dict):
            return {}

        restored: dict[str, VehicleState] = {}
        for vehicle_id, vehicle_dict in raw_vehicles.items():
            if not isinstance(vehicle_dict, dict):
                continue
            try:
                state = normalize_vehicle_payload(
                    vehicle_dict, default_vehicle_id=str(vehicle_id)
                )
            except ValueError as err:
                _LOGGER.warning(
                    "Skipping invalid stored vehicle %s: %s", vehicle_id, err
                )
                continue
            restored[state.vehicle_id] = state

        self.data = restored
        return restored

    async def async_save_stored_state(self) -> None:
        """Persist current vehicle state to Home Assistant Store."""
        if self._store is None:
            return
        payload = {
            "vehicles": {
                vehicle_id: state.to_dict()
                for vehicle_id, state in (self.data or {}).items()
            }
        }
        await self._store.async_save(payload)

    async def async_apply_webhook_payload(self, payload: dict[str, Any]) -> None:
        """Merge/update VehicleState entries from a pushed webhook or service payload.

        Supports both single-vehicle payloads (nested VehicleState JSON or flat
        fields) and batch payloads containing a ``vehicles`` list.
        """
        if not isinstance(payload, dict):
            raise ValueError("Webhook payload must be a JSON object")

        raw_items: list[dict[str, Any]]
        if isinstance(payload.get("vehicles"), list):
            raw_items = [
                item for item in payload["vehicles"] if isinstance(item, dict)
            ]
            if not raw_items:
                raise ValueError("'vehicles' list contains no valid vehicle objects")
        else:
            raw_items = [payload]

        updated: dict[str, VehicleState] = dict(self.data) if self.data else {}
        for item in raw_items:
            replace_dtcs = any(k in item for k in ("dtcs", "dtc", "fault_codes"))
            patch = normalize_vehicle_payload(item)
            existing = updated.get(patch.vehicle_id)
            updated[patch.vehicle_id] = merge_vehicle_state(
                existing,
                patch,
                replace_dtcs=replace_dtcs,
            )

        self.async_set_updated_data(updated)
        await self.async_save_stored_state()

    async def async_persist_tokens(
        self, access_token: str | None, refresh_token: str | None
    ) -> None:
        """Persist refreshed OAuth2 tokens back to config entry data."""
        new_data = dict(self.entry.data)
        changed = False
        if access_token and new_data.get(CONF_TOKEN) != access_token:
            new_data[CONF_TOKEN] = access_token
            changed = True
        if refresh_token and new_data.get(CONF_REFRESH_TOKEN) != refresh_token:
            new_data[CONF_REFRESH_TOKEN] = refresh_token
            changed = True
        if changed:
            self.hass.config_entries.async_update_entry(self.entry, data=new_data)

    async def async_persist_auth(self, fields: dict[str, Any]) -> None:
        """Persist refreshed T-Life auth material (token, sso_session, DAT, …).

        ``fields`` uses the auth manager's own keys (see ``_AUTH_PERSIST_KEYS``); each
        is mapped to its config-entry data key and written only when it changed, so a
        headless id_token/DAT refresh survives restarts without re-login.
        """
        new_data = dict(self.entry.data)
        changed = False
        for key, value in fields.items():
            conf_key = _AUTH_PERSIST_KEYS.get(key)
            if conf_key is None or not value:
                continue
            if new_data.get(conf_key) != value:
                new_data[conf_key] = value
                changed = True
        if changed:
            self.hass.config_entries.async_update_entry(self.entry, data=new_data)
