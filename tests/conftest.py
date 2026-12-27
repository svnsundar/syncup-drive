"""Shared pytest fixtures and lightweight stubs for Home Assistant dependencies.

When ``homeassistant``, ``aiohttp``, or ``voluptuous`` are not installed in the
test environment, minimal compatible stubs are injected into ``sys.modules``
before integration modules are imported. When the real packages are installed,
they are left untouched.
"""

from __future__ import annotations

import json
import secrets
import sys
import types
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Generic, TypeVar

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _ensure_module(name: str) -> types.ModuleType:
    mod = sys.modules.get(name)
    if mod is None:
        mod = types.ModuleType(name)
        mod.__path__ = []  # type: ignore[attr-defined]
        sys.modules[name] = mod
    return mod


def _install_aiohttp_stub() -> None:
    try:
        import aiohttp  # noqa: F401
        return
    except ImportError:
        pass

    aiohttp_mod = _ensure_module("aiohttp")

    class ClientError(Exception):
        """Stub aiohttp.ClientError."""

    class ClientTimeout:
        def __init__(self, total: float | None = None, **kwargs: Any) -> None:
            self.total = total
            self.kwargs = kwargs

    class FakeResponse:
        def __init__(self, data: Any = None, status: int = 200) -> None:
            self.status = status
            self._data = data
            self.text = json.dumps(data) if not isinstance(data, str) else data

        async def json(self, content_type: str | None = None) -> Any:
            if isinstance(self._data, str):
                return json.loads(self._data)
            return self._data

    class FakeRequest:
        def __init__(
            self,
            body: Any = None,
            *,
            headers: dict[str, str] | None = None,
            query: dict[str, str] | None = None,
            json_error: Exception | None = None,
        ) -> None:
            self._body = body
            self.headers = headers or {}
            self.query = query or {}
            self._json_error = json_error

        async def json(self) -> Any:
            if self._json_error is not None:
                raise self._json_error
            return self._body

    def json_response(data: Any, status: int = 200) -> FakeResponse:
        return FakeResponse(data=data, status=status)

    web_mod = _ensure_module("aiohttp.web")
    web_mod.Request = FakeRequest
    web_mod.Response = FakeResponse
    web_mod.json_response = json_response

    aiohttp_mod.ClientError = ClientError
    aiohttp_mod.ClientTimeout = ClientTimeout
    aiohttp_mod.web = web_mod


def _install_voluptuous_stub() -> None:
    try:
        import voluptuous  # noqa: F401
        return
    except ImportError:
        pass

    vol = _ensure_module("voluptuous")
    vol.ALLOW_EXTRA = "allow_extra"

    class _Marker:
        def __init__(self, schema: Any, default: Any = None) -> None:
            self.schema = schema
            self.default = default

        def __hash__(self) -> int:
            return hash(self.schema)

        def __eq__(self, other: object) -> bool:
            if isinstance(other, _Marker):
                return self.schema == other.schema
            return self.schema == other

        def __repr__(self) -> str:
            return f"{type(self).__name__}({self.schema!r}, default={self.default!r})"

    class Optional(_Marker):
        pass

    class Required(_Marker):
        pass

    class Schema:
        def __init__(self, schema: Any, extra: Any = None) -> None:
            self.schema = schema
            self.extra = extra

        def __call__(self, data: Any) -> Any:
            return data

    vol.Optional = Optional
    vol.Required = Required
    vol.Schema = Schema


def _install_homeassistant_stub() -> None:
    try:
        import homeassistant  # noqa: F401
        return
    except ImportError:
        pass

    T = TypeVar("T")

    _ensure_module("homeassistant")

    # homeassistant.const
    ha_const = _ensure_module("homeassistant.const")
    ha_const.PERCENTAGE = "%"

    class EntityCategory(StrEnum):
        CONFIG = "config"
        DIAGNOSTIC = "diagnostic"

    class Platform(StrEnum):
        BINARY_SENSOR = "binary_sensor"
        DEVICE_TRACKER = "device_tracker"
        SENSOR = "sensor"

    class UnitOfElectricPotential(StrEnum):
        VOLT = "V"

    class UnitOfLength(StrEnum):
        MILES = "mi"
        KILOMETERS = "km"

    class UnitOfSpeed(StrEnum):
        MILES_PER_HOUR = "mph"
        KILOMETERS_PER_HOUR = "km/h"

    class UnitOfTime(StrEnum):
        SECONDS = "s"
        MINUTES = "min"

    ha_const.EntityCategory = EntityCategory
    ha_const.Platform = Platform
    ha_const.UnitOfElectricPotential = UnitOfElectricPotential
    ha_const.UnitOfLength = UnitOfLength
    ha_const.UnitOfSpeed = UnitOfSpeed
    ha_const.UnitOfTime = UnitOfTime

    # homeassistant.exceptions
    ha_exc = _ensure_module("homeassistant.exceptions")

    class HomeAssistantError(Exception):
        pass

    class ConfigEntryNotReady(HomeAssistantError):
        pass

    class ConfigEntryAuthFailed(HomeAssistantError):
        pass

    ha_exc.HomeAssistantError = HomeAssistantError
    ha_exc.ConfigEntryNotReady = ConfigEntryNotReady
    ha_exc.ConfigEntryAuthFailed = ConfigEntryAuthFailed

    # homeassistant.core
    ha_core = _ensure_module("homeassistant.core")

    def callback(func: Callable[..., Any]) -> Callable[..., Any]:
        return func

    class ServiceCall:
        def __init__(self, domain: str, service: str, data: dict[str, Any] | None = None) -> None:
            self.domain = domain
            self.service = service
            self.data = data or {}

    class FakeServicesRegistry:
        def __init__(self) -> None:
            self._handlers: dict[tuple[str, str], tuple[Callable[..., Any], Any]] = {}

        def has_service(self, domain: str, service: str) -> bool:
            return (domain, service) in self._handlers

        def async_register(
            self,
            domain: str,
            service: str,
            handler: Callable[..., Any],
            schema: Any = None,
        ) -> None:
            self._handlers[(domain, service)] = (handler, schema)

        def async_remove(self, domain: str, service: str) -> None:
            self._handlers.pop((domain, service), None)

        async def async_call(
            self, domain: str, service: str, data: dict[str, Any] | None = None
        ) -> None:
            handler, _ = self._handlers[(domain, service)]
            await handler(ServiceCall(domain, service, data))

    class FakeConfigEntriesManager:
        def __init__(self) -> None:
            self._entries: dict[str, Any] = {}
            self.updated: list[tuple[Any, dict[str, Any]]] = []
            self.reloaded: list[str] = []
            self.forwarded: list[tuple[Any, list[Any]]] = []
            self.unloaded: list[tuple[Any, list[Any]]] = []

        def add_entry(self, entry: Any) -> None:
            self._entries[entry.entry_id] = entry

        def async_entries(self, domain: str | None = None) -> list[Any]:
            entries = list(self._entries.values())
            if domain is None:
                return entries
            return [e for e in entries if e.domain == domain]

        def async_get_entry(self, entry_id: str) -> Any | None:
            return self._entries.get(entry_id)

        def async_update_entry(self, entry: Any, *, data: dict[str, Any] | None = None, options: dict[str, Any] | None = None) -> None:
            if data is not None:
                entry.data = dict(data)
            if options is not None:
                entry.options = dict(options)
            self.updated.append((entry, dict(entry.data)))

        async def async_reload(self, entry_id: str) -> bool:
            self.reloaded.append(entry_id)
            return True

        async def async_forward_entry_setups(self, entry: Any, platforms: list[Any]) -> None:
            self.forwarded.append((entry, list(platforms)))

        async def async_unload_platforms(self, entry: Any, platforms: list[Any]) -> bool:
            self.unloaded.append((entry, list(platforms)))
            return True

    class HomeAssistant:
        def __init__(self) -> None:
            self.config_entries = FakeConfigEntriesManager()
            self.services = FakeServicesRegistry()
            self.data: dict[str, Any] = {}

        async def async_add_executor_job(self, func: Callable[..., Any], *args: Any) -> Any:
            return func(*args)

    ha_core.HomeAssistant = HomeAssistant
    ha_core.ServiceCall = ServiceCall
    ha_core.callback = callback

    # homeassistant.config_entries
    ha_ce = _ensure_module("homeassistant.config_entries")

    class ConfigEntry(Generic[T]):
        def __init__(
            self,
            *,
            entry_id: str = "test_entry_1",
            domain: str = "syncup_drive",
            title: str = "SyncUP DRIVE",
            data: dict[str, Any] | None = None,
            options: dict[str, Any] | None = None,
            unique_id: str | None = None,
        ) -> None:
            self.entry_id = entry_id
            self.domain = domain
            self.title = title
            self.data = dict(data or {})
            self.options = dict(options or {})
            self.unique_id = unique_id
            self.runtime_data: Any = None
            self._on_unload: list[Callable[[], Any]] = []
            self._update_listeners: list[Callable[..., Any]] = []

        def async_on_unload(self, func: Callable[[], Any]) -> None:
            self._on_unload.append(func)

        def add_update_listener(self, listener: Callable[..., Any]) -> Callable[[], None]:
            self._update_listeners.append(listener)
            return lambda: self._update_listeners.remove(listener)

        def __class_getitem__(cls, item: Any) -> Any:
            return cls

    class _AbortFlow(Exception):
        def __init__(self, reason: str) -> None:
            super().__init__(reason)
            self.reason = reason

    class ConfigFlow:
        VERSION = 1

        def __init_subclass__(cls, domain: str | None = None, **kwargs: Any) -> None:
            super().__init_subclass__(**kwargs)
            cls.domain = domain

        def __init__(self) -> None:
            self.hass: Any = None
            self.context: dict[str, Any] = {}
            self._unique_id: str | None = None
            self._configured_unique_ids: set[str] = set()

        async def async_set_unique_id(self, unique_id: str | None) -> None:
            self._unique_id = unique_id

        def _abort_if_unique_id_configured(self) -> None:
            configured = getattr(self, "_configured_unique_ids", set())
            if getattr(self, "_unique_id", None) and self._unique_id in configured:
                raise _AbortFlow("already_configured")

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "data_schema": data_schema,
                "errors": errors or {},
                "description_placeholders": description_placeholders or {},
            }

        def async_create_entry(
            self,
            *,
            title: str,
            data: dict[str, Any],
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "create_entry",
                "title": title,
                "data": data,
                "description_placeholders": description_placeholders or {},
            }

        def async_abort(self, *, reason: str) -> dict[str, Any]:
            return {"type": "abort", "reason": reason}

        def async_update_reload_and_abort(
            self,
            entry: Any,
            *,
            data: dict[str, Any] | None = None,
            options: dict[str, Any] | None = None,
            reason: str = "reauth_successful",
            **kwargs: Any,
        ) -> dict[str, Any]:
            if self.hass is not None and (data is not None or options is not None):
                self.hass.config_entries.async_update_entry(
                    entry, data=data, options=options
                )
            return {"type": "abort", "reason": reason}

    class OptionsFlow:
        def __init__(self) -> None:
            self.config_entry: Any = None
            self.hass: Any = None

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "data_schema": data_schema,
                "errors": errors or {},
            }

        def async_create_entry(
            self, *, title: str = "", data: dict[str, Any]
        ) -> dict[str, Any]:
            return {"type": "create_entry", "title": title, "data": data}

    ha_ce.ConfigEntry = ConfigEntry
    ha_ce.ConfigFlow = ConfigFlow
    ha_ce.ConfigFlowResult = dict[str, Any]
    ha_ce.OptionsFlow = OptionsFlow

    # homeassistant.components.webhook
    _ensure_module("homeassistant.components")
    ha_webhook = _ensure_module("homeassistant.components.webhook")
    registered_webhooks: dict[str, dict[str, Any]] = {}

    def async_generate_id() -> str:
        return secrets.token_hex(16)

    def async_register(
        hass: Any,
        domain: str,
        name: str,
        webhook_id: str,
        handler: Callable[..., Any],
        allowed_methods: tuple[str, ...] = ("POST",),
    ) -> None:
        registered_webhooks[webhook_id] = {
            "domain": domain,
            "name": name,
            "handler": handler,
            "allowed_methods": allowed_methods,
        }

    def async_unregister(hass: Any, webhook_id: str) -> None:
        registered_webhooks.pop(webhook_id, None)

    ha_webhook.async_generate_id = async_generate_id
    ha_webhook.async_register = async_register
    ha_webhook.async_unregister = async_unregister
    ha_webhook._registered = registered_webhooks

    # homeassistant.components.diagnostics
    ha_diag = _ensure_module("homeassistant.components.diagnostics")
    REDACTED = "**REDACTED**"

    def async_redact_data(data: Any, to_redact: set[str] | frozenset[str]) -> Any:
        if isinstance(data, dict):
            return {
                k: REDACTED if k in to_redact else async_redact_data(v, to_redact)
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [async_redact_data(item, to_redact) for item in data]
        return data

    ha_diag.REDACTED = REDACTED
    ha_diag.async_redact_data = async_redact_data

    # homeassistant.components.device_tracker
    ha_dt = _ensure_module("homeassistant.components.device_tracker")
    ha_dt_ce = _ensure_module("homeassistant.components.device_tracker.config_entry")

    class SourceType(StrEnum):
        GPS = "gps"

    class TrackerEntity:
        pass

    ha_dt.SourceType = SourceType
    ha_dt_ce.TrackerEntity = TrackerEntity

    # homeassistant.components.sensor
    ha_sensor = _ensure_module("homeassistant.components.sensor")

    class SensorDeviceClass(StrEnum):
        DISTANCE = "distance"
        DURATION = "duration"
        SPEED = "speed"
        TIMESTAMP = "timestamp"
        VOLTAGE = "voltage"

    class SensorStateClass(StrEnum):
        MEASUREMENT = "measurement"
        TOTAL_INCREASING = "total_increasing"

    @dataclass(frozen=True, kw_only=True)
    class SensorEntityDescription:
        key: str
        translation_key: str | None = None
        name: str | None = None
        native_unit_of_measurement: str | None = None
        device_class: SensorDeviceClass | None = None
        state_class: SensorStateClass | None = None
        entity_category: Any = None
        icon: str | None = None
        suggested_display_precision: int | None = None
        entity_registry_enabled_default: bool = True

    class SensorEntity:
        pass

    ha_sensor.SensorDeviceClass = SensorDeviceClass
    ha_sensor.SensorStateClass = SensorStateClass
    ha_sensor.SensorEntityDescription = SensorEntityDescription
    ha_sensor.SensorEntity = SensorEntity

    # homeassistant.components.binary_sensor
    ha_bs = _ensure_module("homeassistant.components.binary_sensor")

    class BinarySensorDeviceClass(StrEnum):
        BATTERY = "battery"
        CONNECTIVITY = "connectivity"
        MOTION = "motion"
        POWER = "power"
        PROBLEM = "problem"
        RUNNING = "running"
        TAMPER = "tamper"

    @dataclass(frozen=True, kw_only=True)
    class BinarySensorEntityDescription:
        key: str
        translation_key: str | None = None
        name: str | None = None
        device_class: BinarySensorDeviceClass | None = None
        entity_category: Any = None
        icon: str | None = None
        entity_registry_enabled_default: bool = True

    class BinarySensorEntity:
        pass

    ha_bs.BinarySensorDeviceClass = BinarySensorDeviceClass
    ha_bs.BinarySensorEntityDescription = BinarySensorEntityDescription
    ha_bs.BinarySensorEntity = BinarySensorEntity

    # homeassistant.helpers.*
    _ensure_module("homeassistant.helpers")

    ha_aio = _ensure_module("homeassistant.helpers.aiohttp_client")
    ha_aio.async_get_clientsession = lambda hass, verify_ssl=True: hass.data.get(
        "_test_session"
    )

    ha_dr = _ensure_module("homeassistant.helpers.device_registry")
    ha_dr.DeviceInfo = dict

    ha_ep = _ensure_module("homeassistant.helpers.entity_platform")
    ha_ep.AddEntitiesCallback = Callable[[Any], None]

    ha_typing = _ensure_module("homeassistant.helpers.typing")
    ha_typing.StateType = str | int | float | None

    ha_sel = _ensure_module("homeassistant.helpers.selector")

    class _BaseSelector:
        def __init__(self, config: Any = None) -> None:
            self.config = config

    class NumberSelectorMode(StrEnum):
        BOX = "box"
        SLIDER = "slider"

    class SelectSelectorMode(StrEnum):
        DROPDOWN = "dropdown"
        LIST = "list"

    class TextSelectorType(StrEnum):
        TEXT = "text"
        PASSWORD = "password"
        URL = "url"

    @dataclass
    class NumberSelectorConfig:
        min: float | None = None
        max: float | None = None
        step: float | str | None = None
        unit_of_measurement: str | None = None
        mode: NumberSelectorMode = NumberSelectorMode.BOX

    @dataclass
    class SelectSelectorConfig:
        options: list[Any]
        mode: SelectSelectorMode = SelectSelectorMode.DROPDOWN
        translation_key: str | None = None

    @dataclass
    class TextSelectorConfig:
        type: TextSelectorType = TextSelectorType.TEXT
        multiline: bool = False

    ha_sel.BooleanSelector = _BaseSelector
    ha_sel.NumberSelector = _BaseSelector
    ha_sel.NumberSelectorConfig = NumberSelectorConfig
    ha_sel.NumberSelectorMode = NumberSelectorMode
    ha_sel.SelectSelector = _BaseSelector
    ha_sel.SelectSelectorConfig = SelectSelectorConfig
    ha_sel.SelectSelectorMode = SelectSelectorMode
    ha_sel.TextSelector = _BaseSelector
    ha_sel.TextSelectorConfig = TextSelectorConfig
    ha_sel.TextSelectorType = TextSelectorType

    ha_store = _ensure_module("homeassistant.helpers.storage")

    class Store(Generic[T]):
        def __init__(self, hass: Any, version: int, key: str) -> None:
            self.hass = hass
            self.version = version
            self.key = key
            self._backing: dict[str, Any] = hass.data.setdefault("_stores", {})

        async def async_load(self) -> T | None:
            return self._backing.get(self.key)

        async def async_save(self, data: T) -> None:
            self._backing[self.key] = data

    ha_store.Store = Store

    ha_uc = _ensure_module("homeassistant.helpers.update_coordinator")

    class UpdateFailed(Exception):
        pass

    class DataUpdateCoordinator(Generic[T]):
        def __init__(
            self,
            hass: Any,
            logger: Any,
            *,
            name: str,
            update_interval: Any = None,
        ) -> None:
            self.hass = hass
            self.logger = logger
            self.name = name
            self.update_interval = update_interval
            self.data: T = None  # type: ignore[assignment]
            self.last_update_success = True
            self._listeners: list[Callable[[], None]] = []

        def async_add_listener(
            self, update_callback: Callable[[], None]
        ) -> Callable[[], None]:
            self._listeners.append(update_callback)

            def _remove() -> None:
                if update_callback in self._listeners:
                    self._listeners.remove(update_callback)

            return _remove

        def async_update_listeners(self) -> None:
            for listener in list(self._listeners):
                listener()

        def async_set_updated_data(self, data: T) -> None:
            self.data = data
            self.last_update_success = True
            self.async_update_listeners()

        async def _async_update_data(self) -> T:
            raise NotImplementedError

        async def async_refresh(self) -> None:
            try:
                data = await self._async_update_data()
            except Exception:
                self.last_update_success = False
                raise
            self.async_set_updated_data(data)

        async def async_config_entry_first_refresh(self) -> None:
            await self.async_refresh()

        async def async_request_refresh(self) -> None:
            await self.async_refresh()

    class CoordinatorEntity(Generic[T]):
        def __init__(self, coordinator: T) -> None:
            self.coordinator = coordinator

        @property
        def available(self) -> bool:
            return bool(self.coordinator.last_update_success)

    ha_uc.UpdateFailed = UpdateFailed
    ha_uc.DataUpdateCoordinator = DataUpdateCoordinator
    ha_uc.CoordinatorEntity = CoordinatorEntity


_install_aiohttp_stub()
_install_voluptuous_stub()
_install_homeassistant_stub()


class FakeHTTPResponse:
    """Async context-manager HTTP response double for aiohttp client tests."""

    def __init__(
        self,
        *,
        status: int = 200,
        json_data: Any = None,
        json_error: Exception | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self._json_data = json_data
        self._json_error = json_error
        self.headers = headers or {}

    async def __aenter__(self) -> FakeHTTPResponse:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def read(self) -> bytes:
        return b""

    async def json(self, content_type: str | None = None) -> Any:
        if self._json_error is not None:
            raise self._json_error
        return self._json_data


class FakeHTTPSession:
    """Queue-driven aiohttp ClientSession double that records calls."""

    def __init__(self, responses: list[FakeHTTPResponse | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def _next(self, method: str, url: str, kwargs: dict[str, Any]) -> FakeHTTPResponse:
        self.calls.append((method, url, kwargs))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def get(self, url: str, **kwargs: Any) -> FakeHTTPResponse:
        return self._next("GET", url, kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeHTTPResponse:
        return self._next("POST", url, kwargs)


@pytest.fixture
def hass():
    """Return a fresh stub HomeAssistant instance."""
    from homeassistant.components import webhook
    from homeassistant.core import HomeAssistant

    webhook._registered.clear()
    return HomeAssistant()


@pytest.fixture
def fake_response_cls():
    """Expose FakeHTTPResponse helper."""
    return FakeHTTPResponse


@pytest.fixture
def fake_session_cls():
    """Expose FakeHTTPSession helper."""
    return FakeHTTPSession
