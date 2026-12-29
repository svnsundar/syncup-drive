"""The T-Mobile SyncUP DRIVE integration.

A single self-guided mode: the config flow logs in to T-Mobile ID, self-provisions
the device key, and stores the credentials; here we build the T-Life API client and
coordinator and start polling. All token/DAT renewals are headless (see
:mod:`.auth`). The former demo and webhook push modes were removed.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

import voluptuous as vol
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .auth import AuthConfig, SyncUpDriveAuthManager
from .const import (
    AUTH_TLIFE_POP,
    AUTH_TLIFE_RELAY,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DEVICE_AUTH_PRIVATE_KEY,
    CONF_DH_PRIVATE_KEY,
    CONF_HEADERS,
    CONF_KYOBI_DEVICE_ID,
    CONF_ORIGINATOR_TOKEN,
    CONF_POP_PRIVATE_KEY,
    CONF_RELAY_AUTH_TOKEN,
    CONF_RELAY_STRATEGY,
    CONF_RELAY_URL,
    CONF_REQUEST_TIMEOUT,
    CONF_SCAN_INTERVAL,
    CONF_SESSION_ID,
    CONF_SSO_SESSION_ID,
    CONF_SUBSCRIPTION_KEY,
    CONF_TOKEN,
    CONF_USER_ID,
    CONF_VEHICLES_ENDPOINT,
    CONF_VERIFY_SSL,
    DEFAULT_RELAY_STRATEGY,
    DEFAULT_RELAY_URL,
    DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
    MODE_TLIFE_API,
    SERVICE_REFRESH,
    TLIFE_BASE_URL,
    TLIFE_DAT_BASE_URL,
    TLIFE_EP_DASHBOARD,
)
from .coordinator import SyncUpDriveConfigEntry, SyncUpDriveCoordinator
from .tlife import TLifeApiClient

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [
    Platform.DEVICE_TRACKER,
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
]

REFRESH_SCHEMA = vol.Schema({vol.Optional("entry_id"): str})


def _get_setting(entry: SyncUpDriveConfigEntry, key: str, default: Any = None) -> Any:
    """Return option override if explicitly set, otherwise config entry data."""
    if key in entry.options and entry.options[key] not in (None, ""):
        return entry.options[key]
    return entry.data.get(key, default)


def _parse_json_object(raw: Any, label: str) -> dict[str, Any]:
    """Parse a dict or JSON object string cleanly."""
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as err:
            raise ConfigEntryNotReady(f"Invalid JSON in {label}: {err}") from err
        if not isinstance(parsed, dict):
            raise ConfigEntryNotReady(f"{label} must be a JSON object")
        return parsed
    raise ConfigEntryNotReady(f"{label} must be a JSON object or string")


def _target_coordinators(
    hass: HomeAssistant, entry_id: str | None
) -> list[SyncUpDriveCoordinator]:
    """Return loaded SyncUP DRIVE coordinators matching entry_id (or all)."""
    coordinators: list[SyncUpDriveCoordinator] = []
    for entry in hass.config_entries.async_entries(DOMAIN):
        if entry_id and entry.entry_id != entry_id:
            continue
        coordinator = getattr(entry, "runtime_data", None)
        if isinstance(coordinator, SyncUpDriveCoordinator):
            coordinators.append(coordinator)
    return coordinators


def _async_register_services(hass: HomeAssistant) -> None:
    """Register the manual refresh service once."""

    async def _async_handle_refresh(call: ServiceCall) -> None:
        entry_id = call.data.get("entry_id")
        coordinators = _target_coordinators(hass, entry_id)
        if not coordinators:
            raise HomeAssistantError(
                f"No loaded {DOMAIN} entries found"
                + (f" matching entry_id '{entry_id}'" if entry_id else "")
            )
        for coordinator in coordinators:
            await coordinator.async_request_refresh()

    if not hass.services.has_service(DOMAIN, SERVICE_REFRESH):
        hass.services.async_register(
            DOMAIN, SERVICE_REFRESH, _async_handle_refresh, schema=REFRESH_SCHEMA
        )


def _async_remove_services_if_unused(hass: HomeAssistant, unloading_entry_id: str) -> None:
    """Remove the refresh service when the last loaded config entry unloads."""
    remaining = [
        entry
        for entry in hass.config_entries.async_entries(DOMAIN)
        if entry.entry_id != unloading_entry_id
        and getattr(entry, "runtime_data", None) is not None
    ]
    if remaining:
        return
    if hass.services.has_service(DOMAIN, SERVICE_REFRESH):
        hass.services.async_remove(DOMAIN, SERVICE_REFRESH)


async def _async_update_listener(
    hass: HomeAssistant, entry: SyncUpDriveConfigEntry
) -> None:
    """Reload config entry when options are updated."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_setup_entry(
    hass: HomeAssistant, entry: SyncUpDriveConfigEntry
) -> bool:
    """Set up T-Mobile SyncUP DRIVE from a config entry."""
    scan_interval = int(_get_setting(entry, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
    timeout = float(_get_setting(entry, CONF_REQUEST_TIMEOUT, DEFAULT_REQUEST_TIMEOUT))
    verify_ssl = bool(_get_setting(entry, CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
    headers = _parse_json_object(_get_setting(entry, CONF_HEADERS), CONF_HEADERS)
    base_url = str(_get_setting(entry, CONF_BASE_URL, "") or "").strip() or TLIFE_BASE_URL
    dashboard_endpoint = (
        str(_get_setting(entry, CONF_VEHICLES_ENDPOINT, "") or "").strip()
        or TLIFE_EP_DASHBOARD
    )

    coordinator = SyncUpDriveCoordinator(
        hass,
        entry,
        mode=MODE_TLIFE_API,
        update_interval=timedelta(seconds=scan_interval),
    )

    auth_mode = str(_get_setting(entry, CONF_AUTH_MODE, AUTH_TLIFE_POP))
    session = async_get_clientsession(hass, verify_ssl=verify_ssl)

    if auth_mode == AUTH_TLIFE_RELAY:
        # App-host relay mode: a local service (fed by the real T-Life app on a donor
        # phone) supplies the live swk token / decoded dashboard. HA polls it; it never
        # mints, so no sso_session / DAT material is used here. See docs/APPHOST_RELAY.md.
        from .relay_client import TLifeRelayClient

        coordinator._api_client = TLifeRelayClient(
            session,
            relay_url=str(_get_setting(entry, CONF_RELAY_URL, DEFAULT_RELAY_URL)),
            strategy=str(_get_setting(entry, CONF_RELAY_STRATEGY, DEFAULT_RELAY_STRATEGY)),
            auth_token=(
                str(_get_setting(entry, CONF_RELAY_AUTH_TOKEN, "") or "").strip() or None
            ),
            pop_private_key_pem=(
                str(_get_setting(entry, CONF_POP_PRIVATE_KEY, "") or "").strip() or None
            ),
            kyobi_device_id=(
                str(_get_setting(entry, CONF_KYOBI_DEVICE_ID, "") or "").strip() or None
            ),
            base_url=base_url,
            dashboard_endpoint=dashboard_endpoint,
            static_headers=headers,
            timeout=timeout,
            verify_ssl=verify_ssl,
        )
        await coordinator.async_config_entry_first_refresh()
        entry.runtime_data = coordinator
        _async_register_services(hass)
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
        entry.async_on_unload(entry.add_update_listener(_async_update_listener))
        return True

    auth_config = AuthConfig(
        mode=auth_mode,
        token=str(_get_setting(entry, CONF_TOKEN, "") or "").strip() or None,
        pop_private_key_pem=(
            str(_get_setting(entry, CONF_POP_PRIVATE_KEY, "") or "").strip() or None
        ),
        originator_token=(
            str(_get_setting(entry, CONF_ORIGINATOR_TOKEN, "") or "").strip() or None
        ),
        subscription_key=(
            str(_get_setting(entry, CONF_SUBSCRIPTION_KEY, "") or "").strip() or None
        ),
        dat=str(_get_setting(entry, CONF_DAT, "") or "").strip() or None,
        dh_private_key_pem=(
            str(_get_setting(entry, CONF_DH_PRIVATE_KEY, "") or "").strip() or None
        ),
        sso_session_id=(
            str(_get_setting(entry, CONF_SSO_SESSION_ID, "") or "").strip() or None
        ),
        user_id=str(_get_setting(entry, CONF_USER_ID, "") or "").strip() or None,
        dat_device_id=(
            str(_get_setting(entry, CONF_DAT_DEVICE_ID, "") or "").strip() or None
        ),
        device_auth_private_key_pem=(
            str(_get_setting(entry, CONF_DEVICE_AUTH_PRIVATE_KEY, "") or "").strip()
            or None
        ),
        dat_base_url=TLIFE_DAT_BASE_URL,
        session_id=str(_get_setting(entry, CONF_SESSION_ID, "") or "").strip() or None,
        kyobi_device_id=(
            str(_get_setting(entry, CONF_KYOBI_DEVICE_ID, "") or "").strip() or None
        ),
    )
    auth_manager = SyncUpDriveAuthManager(
        auth_config,
        on_token_update=coordinator.async_persist_tokens,
        on_auth_persist=coordinator.async_persist_auth,
        timeout=timeout,
        verify_ssl=verify_ssl,
    )
    coordinator._api_client = TLifeApiClient(
        session,
        auth_manager,
        base_url=base_url,
        dashboard_endpoint=dashboard_endpoint,
        static_headers=headers,
        timeout=timeout,
        verify_ssl=verify_ssl,
    )
    await coordinator.async_config_entry_first_refresh()

    entry.runtime_data = coordinator
    _async_register_services(hass)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))

    return True


async def async_unload_entry(
    hass: HomeAssistant, entry: SyncUpDriveConfigEntry
) -> bool:
    """Unload a SyncUP DRIVE config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        _async_remove_services_if_unused(hass, entry.entry_id)
    return unload_ok
