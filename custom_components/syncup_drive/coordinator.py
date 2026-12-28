"""DataUpdateCoordinator for the T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import SyncUpDriveAuthError, SyncUpDriveError
from .const import (
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DEVICE_AUTH_PRIVATE_KEY,
    CONF_KYOBI_DEVICE_ID,
    CONF_ORIGINATOR_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_SESSION_ID,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    DOMAIN,
    MODE_TLIFE_API,
)
from .models import VehicleState

_LOGGER = logging.getLogger(__name__)

type SyncUpDriveConfigEntry = ConfigEntry[SyncUpDriveCoordinator]

# Maps the auth manager's persist keys to config-entry data keys.
_AUTH_PERSIST_KEYS: dict[str, str] = {
    "token": CONF_TOKEN,
    "originator_token": CONF_ORIGINATOR_TOKEN,
    "sso_session_id": CONF_SSO_SESSION_ID,
    "dat": CONF_DAT,
    "dat_device_id": CONF_DAT_DEVICE_ID,
    "device_auth_private_key_pem": CONF_DEVICE_AUTH_PRIVATE_KEY,
    "session_id": CONF_SESSION_ID,
    "kyobi_device_id": CONF_KYOBI_DEVICE_ID,
}


class SyncUpDriveCoordinator(DataUpdateCoordinator[dict[str, VehicleState]]):
    """Poll the T-Life SyncUP DRIVE API and persist refreshed auth material."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: SyncUpDriveConfigEntry,
        *,
        mode: str = MODE_TLIFE_API,
        api_client: Any | None = None,
        update_interval: timedelta | None = None,
    ) -> None:
        """Initialize the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=update_interval,
        )
        self.entry = entry
        self._mode = mode
        self._api_client = api_client
        self.data = {}

    @property
    def mode(self) -> str:
        """Return the active operating mode."""
        return self._mode

    async def _async_update_data(self) -> dict[str, VehicleState]:
        """Fetch the latest vehicle state from the T-Life API."""
        if self._api_client is None:
            raise UpdateFailed("API client is not initialized")
        try:
            return await self._api_client.async_fetch_vehicles()
        except SyncUpDriveAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except SyncUpDriveError as err:
            raise UpdateFailed(str(err)) from err

    async def async_persist_tokens(
        self, access_token: str | None, refresh_token: str | None
    ) -> None:
        """Persist a refreshed token back to config entry data."""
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
