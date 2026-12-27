"""T-Life SyncUP DRIVE response mapping and fetch client.

Maps the live ``t-life.t-mobile.com`` responses (``syncup/v3/auth/fetch/dashboard``
and ``.../fetch/thingsById/{id}``) onto :class:`VehicleState`. Field names and
semantics were taken from a decrypted 12.6.1 capture; see
``docs/TLIFE_RECON_FINDINGS.md``.

The client posts the dashboard, which returns every SyncUP "thing"; DRIVE things
are mapped to vehicles. Per-request identity headers (``service-transaction-id``,
``activity-id`` …) are generated here, while static app headers and the auth
material come from configuration.
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from .const import TLIFE_EP_PROFILE, TLIFE_PROFILE_BODY
from .models import (
    VehicleLocation,
    VehicleState,
    safe_float,
    safe_int,
    safe_str,
    utc_now_iso,
)

try:
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None  # type: ignore[assignment]

# vehicleStatus / batteryStatus / engineHealthStatus vocabularies observed.
_IGNITION_ON_STATUSES = frozenset(
    {"DRIVING", "MOVING", "RUNNING", "IGNITION_ON", "ON", "TRIP", "IN_TRIP"}
)
_PARKED_STATUSES = frozenset({"PARKED", "OFF", "IDLE", "STOPPED"})
_LOW_BATTERY_STATUSES = frozenset({"LOW", "CRITICAL", "WEAK", "DEAD", "UNHEALTHY"})
_ENGINE_OK_STATUSES = frozenset({"NO_PROBLEMS", "HEALTHY", "OK", "GOOD", "NORMAL"})

# SyncUP data-call token-type level-of-assurance (data calls use loa2; the ras/v3
# login/mint uses loa0 — see tlife_auth.TOKEN_TYPE_LOA).
TOKEN_TYPE_LOA_DATA = "loa2"

# fetch/dashboard request body, verbatim shape from the 12.6.1 capture. Signed into the
# PoP ``body`` digest, so it must be sent byte-for-byte as signed. ``syncupRefresh`` asks
# the backend to refresh the DRIVE data on this poll.
DASHBOARD_BODY = (
    '{"isSyncupUser":true,"refresh":{"hsiRefresh":false,"storeRefresh":false,'
    '"syncupRefresh":true},"storeDistance":15.0}'
)

# App-identity headers common to the SyncUP data calls. Constants lifted verbatim from
# a T-Life 12.6.1 capture; they identify the app build, not the account, and are
# forge-able (like tlife_auth.RAS_DEVICE_META). Per-request ids come from
# ``dynamic_request_headers``; auth/session headers are added per call.
_COMMON_APP_HEADERS: dict[str, str] = {
    "Accept-Language": "en",
    "app-version": "12.6.1",
    "build-number": "164849",
    "device-oem": "Google",
    "device-model": "Pixel 7",
    "device-os": "android",
    "device-os-version": "37",
    "os-language": "en",
    "timezone": "EST",
    "channel-id": "APP",
    "origin-application-id": "TLIFE",
    "application-id": "TLIFE",
    "app-name": "TLIFE",
    "x-kyobi-appmode": "foreground",
    "engagement-type": "unassisted",
    "user-agent": "okhttp/4.12.0",
    "content-type": "application/json; charset=UTF-8",
    "accept-encoding": "gzip",
}

# Extra x-kyobi-* identity headers the profile bootstrap carries (and PoP-signs).
_PROFILE_KYOBI_HEADERS: dict[str, str] = {
    "x-kyobi-platform": "android",
    "x-kyobi-appversion": "12.6.1",
    "x-kyobi-devicescale": "xhdpi",
    "x-kyobi-osversion": "17",
    "x-kyobi-device": "Google Pixel 7",
    "x-kyobi-location": "granted",
    "x-kyobi-push": "granted",
    "x-kyobi-activityid": "10607",
    "x-kyobi-build": "164849",
}

# ehts for the profile bootstrap PoP (header-name list, WITHOUT the synthetic trailer;
# the signer appends ``http-method;body`` for this POST). Captured from 12.6.1; note it
# differs from the dashboard set (pop.DEFAULT_EHTS_FIELDS): no Syncup-Product / no
# x-kyobi-participantkey, plus the x-kyobi-* identity set and x-kyobi-childsessionid.
PROFILE_EHTS: tuple[str, ...] = (
    "x-api-call", "service-transaction-id", "activity-id", "Accept-Language",
    "app-version", "build-number", "device-oem", "device-model", "device-os",
    "device-os-version", "os-language", "timezone", "timestamp", "channel-id",
    "origin-application-id", "application-id", "app-name", "interaction-id",
    "x-kyobi-appmode", "x-kyobi-deviceid", "X-Annotations", "syncup_trace_id",
    "x-kyobi-platform", "x-kyobi-appversion", "x-kyobi-devicescale", "x-kyobi-osversion",
    "x-kyobi-device", "x-kyobi-location", "x-kyobi-push", "x-kyobi-activityid",
    "x-kyobi-build", "x-kyobi-childsessionid", "engagement-type", "authorization",
    "x-auth-originator", "session-id", "token-type-loa",
)


def epoch_ms_to_iso(value: Any) -> str | None:
    """Convert an epoch-milliseconds value (int or numeric string) to ISO-8601 UTC."""
    ms = safe_int(value)
    if ms is None or ms <= 0:
        return None
    # Values are milliseconds; guard against accidental seconds.
    seconds = ms / 1000.0 if ms > 10_000_000_000 else float(ms)
    try:
        return datetime.fromtimestamp(seconds, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _flagged(thing: dict[str, Any], value_key: str, has_key: str) -> Any:
    """Return ``thing[value_key]`` only when the paired ``has_*`` flag is truthy.

    T-Life marks presence with ``hasLatitude``/``hasVehicleStatus`` etc.; a value
    without its flag set is stale/placeholder and should be ignored.
    """
    if has_key in thing and not thing.get(has_key):
        return None
    return thing.get(value_key)


def map_thing(
    thing: dict[str, Any], *, device: dict[str, Any] | None = None
) -> VehicleState | None:
    """Map one DRIVE ``thing`` (dashboard item or thingsById ``data``) to a vehicle.

    ``device`` is the matching entry from the dashboard ``devices`` list (or the
    embedded ``device`` object in a thingsById response), used for connectivity and
    hardware model. Returns None for non-DRIVE things.
    """
    thing_type = safe_str(thing.get("thingType"))
    if thing_type is not None and thing_type.upper() != "DRIVE":
        return None

    vehicle_id = safe_str(thing.get("thingId")) or safe_str(thing.get("vehicleId"))
    if not vehicle_id:
        return None
    name = safe_str(thing.get("thingName")) or f"Vehicle {vehicle_id}"
    device = device or thing.get("device") or {}

    lat = safe_float(_flagged(thing, "latitude", "hasLatitude"))
    lon = safe_float(_flagged(thing, "longitude", "hasLongitude"))
    ts = epoch_ms_to_iso(_flagged(thing, "lastUpdatedAt", "hasLastUpdatedAt"))
    location = None
    if lat is not None or lon is not None:
        location = VehicleLocation(latitude=lat, longitude=lon, timestamp=ts)

    vehicle_status = safe_str(_flagged(thing, "vehicleStatus", "hasVehicleStatus"))
    vs_upper = vehicle_status.upper() if vehicle_status else None
    is_parked = (vs_upper in _PARKED_STATUSES) if vs_upper else None
    ignition_on = (vs_upper in _IGNITION_ON_STATUSES) if vs_upper else None

    battery_status = safe_str(_flagged(thing, "batteryStatus", "hasBatteryStatus"))
    low_battery = (
        battery_status.upper() in _LOW_BATTERY_STATUSES if battery_status else None
    )
    engine_status = safe_str(_flagged(thing, "engineHealthStatus", "hasEngineHealthStatus"))
    check_engine_on = (
        engine_status.upper() not in _ENGINE_OK_STATUSES if engine_status else None
    )

    # batteryLevel is reported in millivolts (e.g. 12142 -> 12.142 V).
    battery_voltage = None
    raw_mv = safe_float(_flagged(thing, "batteryLevel", "hasBatteryLevel"))
    if raw_mv is not None and raw_mv > 1000:
        battery_voltage = round(raw_mv / 1000.0, 3)

    wifi_status = safe_str(device.get("wifiStatus"))
    dev_status = safe_str(device.get("status"))
    is_online: bool | None = None
    if wifi_status is not None:
        is_online = wifi_status.upper() == "ONLINE"
    elif dev_status is not None:
        is_online = dev_status.upper() == "ACTIVE"

    return VehicleState(
        vehicle_id=vehicle_id,
        name=name,
        vin=safe_str(thing.get("vin")),
        make=safe_str(thing.get("vehicleMake")),
        model=safe_str(thing.get("vehicleModel")),
        year=safe_int(thing.get("vehicleYear")),
        device_id=safe_str(thing.get("deviceId")),
        device_model=safe_str(device.get("model")),
        location=location,
        fuel_level_pct=safe_float(
            _flagged(thing, "fuelLevelPercent", "hasFuelLevelPercent")
        ),
        battery_voltage=battery_voltage,
        odometer_miles=safe_float(thing.get("odometerReading")),
        ignition_on=ignition_on,
        is_parked=is_parked,
        is_online=is_online,
        check_engine_on=check_engine_on,
        low_battery=low_battery,
        last_updated=ts or utc_now_iso(),
        raw_data={
            "fuelLevelStatus": thing.get("fuelLevelStatus"),
            "batteryStatus": battery_status,
            "engineHealthStatus": engine_status,
            "vehicleStatus": vehicle_status,
        },
    )


def map_dashboard(payload: dict[str, Any]) -> dict[str, VehicleState]:
    """Map a ``fetch/dashboard`` response to ``{vehicle_id: VehicleState}``."""
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data")
    syncup = data.get("syncupResponse") if isinstance(data, dict) else None
    if not isinstance(syncup, dict):
        return {}

    devices_by_id: dict[str, dict[str, Any]] = {}
    for dev in syncup.get("devices") or []:
        if isinstance(dev, dict):
            dev_id = safe_str(dev.get("id"))
            if dev_id:
                devices_by_id[dev_id] = dev

    vehicles: dict[str, VehicleState] = {}
    for item in syncup.get("items") or []:
        if not isinstance(item, dict):
            continue
        device = devices_by_id.get(safe_str(item.get("deviceId")) or "")
        state = map_thing(item, device=device)
        if state is not None:
            vehicles[state.vehicle_id] = state
    return vehicles


def map_thing_by_id(payload: dict[str, Any]) -> VehicleState | None:
    """Map a ``fetch/thingsById/{id}`` response to a single ``VehicleState``."""
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    if not isinstance(data, dict):
        return None
    return map_thing(data)


def dynamic_request_headers() -> dict[str, str]:
    """Generate the per-request identity headers the gateway (and PoP) expect."""
    return {
        "service-transaction-id": str(uuid.uuid4()),
        "activity-id": str(uuid.uuid4()),
        "interaction-id": str(uuid.uuid4()),
        "syncup_trace_id": uuid.uuid4().hex,
        "timestamp": str(int(time.time() * 1000)),
    }


class TLifeApiClient:
    """Duck-typed fetch client (``async_fetch_vehicles``) for T-Life PoP mode.

    Posts the dashboard and maps DRIVE things. ``static_headers`` supplies the app
    identity headers listed in the PoP ``ehts`` (e.g. ``Syncup-Product``,
    ``app-name``, ``x-kyobi-participantkey`` …); the access token, originator token
    and subscription key are attached by the auth manager.
    """

    def __init__(
        self,
        session: Any,
        auth_manager: Any,
        *,
        base_url: str,
        dashboard_endpoint: str,
        static_headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        verify_ssl: bool = True,
    ) -> None:
        """Initialize the T-Life client."""
        self._session = session
        self._auth = auth_manager
        self._base_url = base_url.rstrip("/") + "/"
        self._endpoint = dashboard_endpoint.lstrip("/")
        self._static_headers = dict(static_headers or {})
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._kyobi_device_id: str | None = None

    # ---- header assembly (values + ehts must agree; see pop.py) ------------------

    def _common_headers(self) -> dict[str, str]:
        """App-identity + fresh per-request headers shared by SyncUP data calls."""
        return {
            **_COMMON_APP_HEADERS,
            **self._static_headers,
            **dynamic_request_headers(),
        }

    def _dashboard_headers(self, participant_key: str) -> dict[str, str]:
        """Full header set for ``fetch/dashboard`` (matches pop.DEFAULT_EHTS_FIELDS)."""
        headers = self._common_headers()
        headers["Syncup-Product"] = "DRIVE"
        headers["X-Annotations"] = "POST"
        headers["x-api-call"] = "Connect"
        headers["token-type-loa"] = TOKEN_TYPE_LOA_DATA
        headers["session-id"] = self._auth.syncup_session_id or ""
        headers["x-kyobi-deviceid"] = self._kyobi_device_id or ""
        if participant_key:
            headers["x-kyobi-participantkey"] = participant_key
        headers.update(self._auth.get_headers())  # authorization / x-auth-originator
        return headers

    def _profile_headers(self) -> dict[str, str]:
        """Full header set for the ``profile/v2/fetch/profile`` bootstrap (PROFILE_EHTS)."""
        headers = self._common_headers()
        headers.update(_PROFILE_KYOBI_HEADERS)
        headers["X-Annotations"] = "vgh0, POST"
        headers["x-api-call"] = "DefaultUseCase"
        headers["token-type-loa"] = TOKEN_TYPE_LOA_DATA
        headers["session-id"] = self._auth.syncup_session_id or ""
        headers["x-kyobi-deviceid"] = self._kyobi_device_id or ""
        headers["x-kyobi-childsessionid"] = str(uuid.uuid4())
        headers.update(self._auth.get_headers())  # authorization / x-auth-originator
        return headers

    async def _async_ensure_participant_key(self) -> str:
        """Return the ``x-kyobi-participantkey``, fetching it via the profile call once.

        Cached in the auth manager for the life of the session; the auth manager drops
        it whenever the id_token (and ``session-id``) rolls, so it is refetched against
        the fresh session automatically.
        """
        existing = self._auth.participant_key
        if existing:
            return existing
        key = await self._async_fetch_participant_key()
        if key:
            await self._auth.store_participant_key(key)
        return key or ""

    async def _async_fetch_participant_key(self) -> str | None:
        """POST the profile bootstrap and read the ``x-kyobi-participantkey`` header."""
        from .api import SyncUpDriveConnectionError

        url = self._base_url + TLIFE_EP_PROFILE
        body = TLIFE_PROFILE_BODY
        headers = self._profile_headers()
        pop = self._auth.build_pop_header(
            "POST", "/" + TLIFE_EP_PROFILE, headers, body=body, ehts_fields=PROFILE_EHTS
        )
        if pop:
            headers["x-authorization"] = pop

        request_kwargs: dict[str, Any] = {"headers": headers, "data": body}
        if aiohttp is not None:
            request_kwargs["timeout"] = aiohttp.ClientTimeout(total=self._timeout)
            if not self._verify_ssl:
                request_kwargs["ssl"] = False
        try:
            async with self._session.post(url, **request_kwargs) as response:
                resp_headers = getattr(response, "headers", None) or {}
                participant_key = resp_headers.get("x-kyobi-participantkey")
                reader = getattr(response, "read", None)
                if callable(reader):
                    await reader()  # drain the body so the connection is reusable
                status = response.status
        except TimeoutError as err:
            raise SyncUpDriveConnectionError("T-Life profile bootstrap timed out") from err
        except Exception as err:
            if aiohttp is not None and isinstance(err, aiohttp.ClientError):
                raise SyncUpDriveConnectionError(
                    f"T-Life profile bootstrap network error: {err}"
                ) from err
            raise SyncUpDriveConnectionError(
                f"Unexpected T-Life profile bootstrap error: {err}"
            ) from err
        if status in {401, 403}:
            from .api import SyncUpDriveAuthError

            raise SyncUpDriveAuthError(
                f"T-Life profile bootstrap authentication failed (HTTP {status})"
            )
        return participant_key

    async def async_fetch_vehicles(self) -> dict[str, VehicleState]:
        """Fetch the dashboard and return mapped vehicle states.

        Order matters: ensure a live id_token (the auth manager mints/renews it and
        captures the rolling ``session-id``), ensure our ``x-kyobi-deviceid`` and the
        profile ``x-kyobi-participantkey``, then sign and POST the dashboard.
        """
        from .api import SyncUpDriveConnectionError, SyncUpDriveMappingError

        await self._auth.async_get_access_token(self._session)
        self._kyobi_device_id = await self._auth.ensure_kyobi_device_id()
        participant_key = await self._async_ensure_participant_key()

        url = self._base_url + self._endpoint
        body = DASHBOARD_BODY
        headers = self._dashboard_headers(participant_key)
        pop = self._auth.build_pop_header("POST", "/" + self._endpoint, headers, body=body)
        if pop:
            headers["x-authorization"] = pop

        request_kwargs: dict[str, Any] = {"headers": headers, "data": body}
        if aiohttp is not None:
            request_kwargs["timeout"] = aiohttp.ClientTimeout(total=self._timeout)
            if not self._verify_ssl:
                request_kwargs["ssl"] = False

        try:
            async with self._session.post(url, **request_kwargs) as response:
                status = response.status
                if status in {401, 403}:
                    from .api import SyncUpDriveAuthError

                    raise SyncUpDriveAuthError(
                        f"T-Life API authentication failed (HTTP {status})"
                    )
                if status >= 400:
                    raise SyncUpDriveConnectionError(
                        f"T-Life dashboard request failed with HTTP {status}"
                    )
                try:
                    payload = await response.json(content_type=None)
                except (ValueError, TypeError) as err:
                    raise SyncUpDriveMappingError(
                        f"T-Life response was not valid JSON: {err}"
                    ) from err
        except (SyncUpDriveConnectionError, SyncUpDriveMappingError):
            raise
        except TimeoutError as err:
            raise SyncUpDriveConnectionError(
                f"T-Life request timed out after {self._timeout}s"
            ) from err
        except Exception as err:
            from .api import SyncUpDriveAuthError

            if isinstance(err, SyncUpDriveAuthError):
                raise
            if aiohttp is not None and isinstance(err, aiohttp.ClientError):
                raise SyncUpDriveConnectionError(f"T-Life network error: {err}") from err
            raise SyncUpDriveConnectionError(f"Unexpected T-Life error: {err}") from err

        return map_dashboard(payload)

    def build_pop_signer_preview(self) -> str | None:  # pragma: no cover - convenience
        """Return this key's RSA PoP public PEM (the DAT ``cnf``), if a signer exists."""
        signer = getattr(self._auth, "_pop_signer", None)
        return signer.public_pem() if signer is not None else None
