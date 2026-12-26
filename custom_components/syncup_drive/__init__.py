"""The T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

import hmac
import json
import logging
from datetime import timedelta
from typing import Any

import voluptuous as vol
from aiohttp import web
from homeassistant.components import webhook
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store

from .api import (
    DemoVehicleClient,
    SyncUpDriveApiClient,
    SyncUpDriveMappingError,
    load_endpoint_profile_from_file,
)
from .auth import AuthConfig, SyncUpDriveAuthManager
from .const import (
    AUTH_NONE,
    AUTH_TLIFE_POP,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_CLIENT_ID,
    CONF_CLIENT_SECRET,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DEMO_SIMULATE,
    CONF_DH_PRIVATE_KEY,
    CONF_ENDPOINT_PROFILE,
    CONF_ENDPOINT_PROFILE_PATH,
    CONF_HEADERS,
    CONF_HTTP_METHOD,
    CONF_MODE,
    CONF_ORIGINATOR_TOKEN,
    CONF_POP_PRIVATE_KEY,
    CONF_REFRESH_TOKEN,
    CONF_REQUEST_TIMEOUT,
    CONF_SCAN_INTERVAL,
    CONF_SSO_SESSION_ID,
    CONF_SUBSCRIPTION_KEY,
    CONF_TOKEN,
    CONF_TOKEN_SCOPE,
    CONF_TOKEN_URL,
    CONF_USER_ID,
    CONF_VEHICLES_ENDPOINT,
    CONF_VERIFY_SSL,
    CONF_WEBHOOK_ID,
    CONF_WEBHOOK_SECRET,
    DEFAULT_DEMO_SIMULATE,
    DEFAULT_ENDPOINT_PROFILE,
    DEFAULT_HTTP_METHOD,
    DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
    MODE_DEMO,
    MODE_TLIFE_API,
    MODE_WEBHOOK,
    SERVICE_REFRESH,
    SERVICE_UPDATE_VEHICLE_STATE,
    STORAGE_KEY_PREFIX,
    STORAGE_VERSION,
    TLIFE_BASE_URL,
    TLIFE_DAT_BASE_URL,
    TLIFE_EP_DASHBOARD,
    WEBHOOK_SECRET_HEADER,
    WEBHOOK_SECRET_QUERY,
)
from .coordinator import SyncUpDriveConfigEntry, SyncUpDriveCoordinator

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [
    Platform.DEVICE_TRACKER,
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
]

UPDATE_VEHICLE_STATE_SCHEMA = vol.Schema(
    {
        vol.Optional("entry_id"): str,
        vol.Optional("payload"): dict,
    },
    extra=vol.ALLOW_EXTRA,
)

REFRESH_SCHEMA = vol.Schema(
    {
        vol.Optional("entry_id"): str,
    }
)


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


async def _async_resolve_endpoint_profile(
    hass: HomeAssistant, entry: SyncUpDriveConfigEntry
) -> dict[str, Any]:
    """Resolve endpoint profile from inline JSON/dict or file path."""
    profile_path = str(_get_setting(entry, CONF_ENDPOINT_PROFILE_PATH, "") or "").strip()
    if profile_path:
        try:
            return await hass.async_add_executor_job(
                load_endpoint_profile_from_file, profile_path
            )
        except SyncUpDriveMappingError as err:
            raise ConfigEntryNotReady(str(err)) from err

    inline = _get_setting(entry, CONF_ENDPOINT_PROFILE)
    parsed = _parse_json_object(inline, CONF_ENDPOINT_PROFILE)
    if parsed:
        return parsed
    return dict(DEFAULT_ENDPOINT_PROFILE)


def _extract_webhook_secret(request: web.Request) -> str | None:
    """Extract optional webhook secret from header, bearer token, or query param."""
    header_val = request.headers.get(WEBHOOK_SECRET_HEADER)
    if header_val:
        return header_val.strip()

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()

    query_val = request.query.get(WEBHOOK_SECRET_QUERY)
    if query_val:
        return query_val.strip()

    return None


def _make_webhook_handler(
    coordinator: SyncUpDriveCoordinator, expected_secret: str | None
):
    """Build an aiohttp webhook handler bound to a coordinator."""

    async def _handle_webhook(
        hass: HomeAssistant, webhook_id: str, request: web.Request
    ) -> web.Response:
        if expected_secret:
            provided = _extract_webhook_secret(request)
            if not provided or not hmac.compare_digest(provided, expected_secret):
                _LOGGER.warning(
                    "Rejected webhook %s due to missing/invalid secret", webhook_id
                )
                return web.json_response(
                    {"status": "error", "message": "Invalid webhook secret"},
                    status=401,
                )

        try:
            payload = await request.json()
        except (ValueError, TypeError):
            return web.json_response(
                {"status": "error", "message": "Invalid JSON payload"},
                status=400,
            )

        if not isinstance(payload, dict):
            return web.json_response(
                {"status": "error", "message": "Payload must be a JSON object"},
                status=400,
            )

        try:
            await coordinator.async_apply_webhook_payload(payload)
        except ValueError as err:
            return web.json_response(
                {"status": "error", "message": str(err)},
                status=400,
            )

        return web.json_response(
            {
                "status": "ok",
                "vehicles": list((coordinator.data or {}).keys()),
            },
            status=200,
        )

    return _handle_webhook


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
    """Register domain services once."""

    async def _async_handle_update_vehicle_state(call: ServiceCall) -> None:
        data = dict(call.data)
        entry_id = data.pop("entry_id", None)
        nested_payload = data.pop("payload", None)

        payload: dict[str, Any] = {}
        if isinstance(nested_payload, dict):
            payload.update(nested_payload)
        payload.update(data)

        coordinators = _target_coordinators(hass, entry_id)
        if not coordinators:
            raise HomeAssistantError(
                f"No loaded {DOMAIN} entries found"
                + (f" matching entry_id '{entry_id}'" if entry_id else "")
            )

        for coordinator in coordinators:
            try:
                await coordinator.async_apply_webhook_payload(payload)
            except ValueError as err:
                raise HomeAssistantError(str(err)) from err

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

    if not hass.services.has_service(DOMAIN, SERVICE_UPDATE_VEHICLE_STATE):
        hass.services.async_register(
            DOMAIN,
            SERVICE_UPDATE_VEHICLE_STATE,
            _async_handle_update_vehicle_state,
            schema=UPDATE_VEHICLE_STATE_SCHEMA,
        )

    if not hass.services.has_service(DOMAIN, SERVICE_REFRESH):
        hass.services.async_register(
            DOMAIN,
            SERVICE_REFRESH,
            _async_handle_refresh,
            schema=REFRESH_SCHEMA,
        )


def _async_remove_services_if_unused(hass: HomeAssistant, unloading_entry_id: str) -> None:
    """Remove domain services when the last loaded config entry unloads."""
    remaining = [
        entry
        for entry in hass.config_entries.async_entries(DOMAIN)
        if entry.entry_id != unloading_entry_id
        and getattr(entry, "runtime_data", None) is not None
    ]
    if remaining:
        return
    if hass.services.has_service(DOMAIN, SERVICE_UPDATE_VEHICLE_STATE):
        hass.services.async_remove(DOMAIN, SERVICE_UPDATE_VEHICLE_STATE)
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
    mode = str(_get_setting(entry, CONF_MODE, MODE_DEMO))
    scan_interval = int(_get_setting(entry, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
    store: Store[dict[str, Any]] = Store(
        hass, STORAGE_VERSION, f"{STORAGE_KEY_PREFIX}.{entry.entry_id}"
    )

    api_client: SyncUpDriveApiClient | None = None
    demo_client: DemoVehicleClient | None = None
    webhook_id: str | None = None

    if mode == MODE_DEMO:
        simulate = bool(_get_setting(entry, CONF_DEMO_SIMULATE, DEFAULT_DEMO_SIMULATE))
        demo_client = DemoVehicleClient(simulate=simulate)
        coordinator = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=mode,
            demo_client=demo_client,
            store=store,
            update_interval=timedelta(seconds=scan_interval),
        )
        await coordinator.async_config_entry_first_refresh()

    elif mode == MODE_WEBHOOK:
        webhook_id = str(_get_setting(entry, CONF_WEBHOOK_ID, "") or "").strip()
        if not webhook_id:
            webhook_id = webhook.async_generate_id()
            new_data = dict(entry.data)
            new_data[CONF_WEBHOOK_ID] = webhook_id
            hass.config_entries.async_update_entry(entry, data=new_data)

        webhook_secret = (
            str(_get_setting(entry, CONF_WEBHOOK_SECRET, "") or "").strip() or None
        )
        coordinator = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=mode,
            store=store,
            webhook_id=webhook_id,
            update_interval=None,
        )
        restored = await coordinator.async_load_stored_state()
        coordinator.async_set_updated_data(restored)

        webhook.async_register(
            hass,
            DOMAIN,
            entry.title,
            webhook_id,
            _make_webhook_handler(coordinator, webhook_secret),
            allowed_methods=("POST", "PUT"),
        )
        entry.async_on_unload(
            lambda wid=webhook_id: webhook.async_unregister(hass, wid)
        )

    elif mode == MODE_TLIFE_API:
        base_url = str(_get_setting(entry, CONF_BASE_URL, "") or "").strip()
        vehicles_endpoint = str(
            _get_setting(entry, CONF_VEHICLES_ENDPOINT, "") or ""
        ).strip()
        http_method = str(
            _get_setting(entry, CONF_HTTP_METHOD, DEFAULT_HTTP_METHOD)
        ).upper()
        timeout = float(_get_setting(entry, CONF_REQUEST_TIMEOUT, DEFAULT_REQUEST_TIMEOUT))
        verify_ssl = bool(_get_setting(entry, CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
        headers = _parse_json_object(_get_setting(entry, CONF_HEADERS), CONF_HEADERS)
        endpoint_profile = await _async_resolve_endpoint_profile(hass, entry)

        coordinator = SyncUpDriveCoordinator(
            hass,
            entry,
            mode=mode,
            store=store,
            update_interval=timedelta(seconds=scan_interval),
        )

        auth_config = AuthConfig(
            mode=str(_get_setting(entry, CONF_AUTH_MODE, AUTH_NONE)),
            token=str(_get_setting(entry, CONF_TOKEN, "") or "").strip() or None,
            refresh_token=(
                str(_get_setting(entry, CONF_REFRESH_TOKEN, "") or "").strip() or None
            ),
            client_id=str(_get_setting(entry, CONF_CLIENT_ID, "") or "").strip() or None,
            client_secret=(
                str(_get_setting(entry, CONF_CLIENT_SECRET, "") or "").strip() or None
            ),
            token_url=str(_get_setting(entry, CONF_TOKEN_URL, "") or "").strip() or None,
            scope=str(_get_setting(entry, CONF_TOKEN_SCOPE, "") or "").strip() or None,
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
            dat_base_url=TLIFE_DAT_BASE_URL,
        )
        auth_manager = SyncUpDriveAuthManager(
            auth_config,
            on_token_update=coordinator.async_persist_tokens,
            on_auth_persist=coordinator.async_persist_auth,
            timeout=timeout,
            verify_ssl=verify_ssl,
        )
        session = async_get_clientsession(hass, verify_ssl=verify_ssl)
        if auth_config.mode == AUTH_TLIFE_POP:
            from .tlife import TLifeApiClient

            api_client = TLifeApiClient(
                session,
                auth_manager,
                base_url=base_url or TLIFE_BASE_URL,
                dashboard_endpoint=vehicles_endpoint or TLIFE_EP_DASHBOARD,
                static_headers=headers,
                timeout=timeout,
                verify_ssl=verify_ssl,
            )
        else:
            api_client = SyncUpDriveApiClient(
                session,
                base_url=base_url,
                vehicles_endpoint=vehicles_endpoint,
                auth_manager=auth_manager,
                headers=headers,
                endpoint_profile=endpoint_profile,
                http_method=http_method,
                timeout=timeout,
                verify_ssl=verify_ssl,
            )
        coordinator._api_client = api_client
        await coordinator.async_config_entry_first_refresh()

    else:
        raise ConfigEntryNotReady(f"Unsupported operating mode: {mode}")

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
