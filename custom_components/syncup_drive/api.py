"""Async API client, declarative profile parser, and demo provider for SyncUP DRIVE."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from .auth import SyncUpDriveAuthManager
from .const import (
    DEFAULT_ENDPOINT_PROFILE,
    DEFAULT_HTTP_METHOD,
    DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_VERIFY_SSL,
)
from .models import (
    TripSummary,
    VehicleDTC,
    VehicleLocation,
    VehicleState,
    normalize_dtcs,
    safe_bool,
    safe_float,
    safe_int,
    safe_str,
    utc_now_iso,
)

try:
    import aiohttp
except ImportError:  # pragma: no cover - allows standalone unit tests without aiohttp
    aiohttp = None  # type: ignore[assignment]

# Safe token matcher for JSON paths: dot identifiers, [0] indices, ['key'] / ["key"].
_PATH_TOKEN_RE = re.compile(
    r"""
    (?:\[\s*(?P<index>\d+)\s*\])         # [0]
    | (?:\[\s*'(?P<sq>[^']*)'\s*\])      # ['key']
    | (?:\[\s*"(?P<dq>[^"]*)"\s*\])      # ["key"]
    | (?:\.?(?P<key>[^.\[\]]+))          # key or .key
    """,
    re.VERBOSE,
)

_METADATA_PROFILE_KEYS = frozenset(
    {
        "vehicles_path",
        "items_path",
        "base_url",
        "vehicles_endpoint",
        "http_method",
        "auth_mode",
        "headers",
        "fields",
        "field_map",
        "description",
        "notes",
        "version",
        "name_template",
    }
)


class SyncUpDriveError(Exception):
    """Base exception for SyncUP DRIVE errors."""


class SyncUpDriveAuthError(SyncUpDriveError):
    """Raised when authentication or token refresh fails."""


class SyncUpDriveConnectionError(SyncUpDriveError):
    """Raised when a network request or HTTP call fails."""


class SyncUpDriveMappingError(SyncUpDriveError):
    """Raised when an endpoint profile or JSON payload cannot be mapped."""


def _tokenize_json_path(path: str) -> list[str | int]:
    """Parse a dot/bracket JSON path into safe lookup tokens (no eval)."""
    cleaned = path.strip()
    if not cleaned or cleaned == "$":
        return []
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("$["):
        cleaned = cleaned[1:]

    tokens: list[str | int] = []
    pos = 0
    length = len(cleaned)
    while pos < length:
        if cleaned[pos] == ".":
            pos += 1
            continue
        match = _PATH_TOKEN_RE.match(cleaned, pos)
        if not match:
            raise SyncUpDriveMappingError(f"Invalid JSON path syntax: {path!r}")
        if match.group("index") is not None:
            tokens.append(int(match.group("index")))
        elif match.group("sq") is not None:
            tokens.append(match.group("sq"))
        elif match.group("dq") is not None:
            tokens.append(match.group("dq"))
        elif match.group("key") is not None:
            key = match.group("key").strip()
            if key == "":
                raise SyncUpDriveMappingError(f"Empty segment in JSON path: {path!r}")
            tokens.append(key)
        pos = match.end()
    return tokens


def extract_json_path(
    data: Any,
    path: str | list[str | int] | None,
    default: Any = None,
) -> Any:
    """Safely extract a value from nested dict/list structures using dot/index paths.

    Supports:
    - Dot notation: ``"location.latitude"``
    - Leading JSONPath root: ``"$.data.vehicles[0].vin"``
    - Array indexing: ``"items[0].name"`` or ``"items.0.name"``
    - Quoted keys: ``"data['vehicle-id']"`` or ``'meta["lastUpdated"]'``
    - Candidate fallback paths passed as a list of strings (Wait: if list contains
      non-string ints, treat it as a pre-tokenized path).
    """
    if path is None or path == "":
        return default

    if isinstance(path, list):
        # Treat list of ints/single tokens vs list of fallback path strings cleanly.
        if all(isinstance(item, int) for item in path):
            tokens: list[str | int] = list(path)
        elif any(isinstance(item, int) for item in path):
            tokens = list(path)
        else:
            for candidate in path:
                value = extract_json_path(data, candidate, default=default)
                if value is not default and value is not None:
                    return value
            return default
    elif isinstance(path, str):
        tokens = _tokenize_json_path(path)
    else:
        return default

    current = data
    for token in tokens:
        if isinstance(current, dict):
            if isinstance(token, str) and token in current:
                current = current[token]
            elif str(token) in current:
                current = current[str(token)]
            else:
                return default
        elif isinstance(current, list):
            if isinstance(token, int):
                idx = token
            elif isinstance(token, str) and token.isdigit():
                idx = int(token)
            else:
                return default
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return default
        else:
            return default
    return current


def _extract_field(item: Any, field_map: dict[str, Any], key: str) -> Any:
    """Extract a mapped field using its configured JSON path."""
    spec = field_map.get(key)
    if spec is None:
        return None
    if isinstance(spec, (str, list)):
        return extract_json_path(item, spec, default=None)
    return None


def _get_field_map(profile_dict: dict[str, Any]) -> dict[str, Any]:
    """Return normalized field mapping dict from either fields/field_map/top-level."""
    fields = profile_dict.get("fields")
    if isinstance(fields, dict):
        return fields
    field_map = profile_dict.get("field_map")
    if isinstance(field_map, dict):
        return field_map
    return {
        k: v
        for k, v in profile_dict.items()
        if k not in _METADATA_PROFILE_KEYS and isinstance(v, (str, list, dict))
    }


def _extract_location_from_profile(
    item: Any, field_map: dict[str, Any]
) -> VehicleLocation | None:
    """Extract VehicleLocation from either nested `location` dict or flat map keys."""
    loc_spec = field_map.get("location")
    if isinstance(loc_spec, dict):
        latitude = safe_float(extract_json_path(item, loc_spec.get("latitude")))
        longitude = safe_float(extract_json_path(item, loc_spec.get("longitude")))
        accuracy = safe_float(extract_json_path(item, loc_spec.get("accuracy")))
        speed_mph = safe_float(extract_json_path(item, loc_spec.get("speed_mph")))
        heading = safe_float(extract_json_path(item, loc_spec.get("heading")))
        address = safe_str(extract_json_path(item, loc_spec.get("address")))
        timestamp = safe_str(extract_json_path(item, loc_spec.get("timestamp")))
    else:
        latitude = safe_float(
            _extract_field(item, field_map, "latitude")
            if field_map.get("latitude")
            else _extract_field(item, field_map, "location.latitude")
        )
        longitude = safe_float(
            _extract_field(item, field_map, "longitude")
            if field_map.get("longitude")
            else _extract_field(item, field_map, "location.longitude")
        )
        accuracy = safe_float(
            _extract_field(item, field_map, "accuracy")
            if field_map.get("accuracy")
            else _extract_field(item, field_map, "location.accuracy")
        )
        speed_mph = safe_float(
            _extract_field(item, field_map, "speed_mph")
            if field_map.get("speed_mph")
            else _extract_field(item, field_map, "location.speed_mph")
        )
        heading = safe_float(
            _extract_field(item, field_map, "heading")
            if field_map.get("heading")
            else _extract_field(item, field_map, "location.heading")
        )
        address = safe_str(
            _extract_field(item, field_map, "address")
            if field_map.get("address")
            else _extract_field(item, field_map, "location.address")
        )
        timestamp = safe_str(
            _extract_field(item, field_map, "location_timestamp")
            if field_map.get("location_timestamp")
            else _extract_field(item, field_map, "location.timestamp")
        )

        if isinstance(loc_spec, str):
            raw_loc = extract_json_path(item, loc_spec)
            if isinstance(raw_loc, dict):
                latitude = latitude if latitude is not None else safe_float(
                    raw_loc.get("latitude") or raw_loc.get("lat")
                )
                longitude = longitude if longitude is not None else safe_float(
                    raw_loc.get("longitude")
                    or raw_loc.get("lon")
                    or raw_loc.get("lng")
                )
                accuracy = accuracy if accuracy is not None else safe_float(
                    raw_loc.get("accuracy")
                )
                speed_mph = speed_mph if speed_mph is not None else safe_float(
                    raw_loc.get("speed_mph") or raw_loc.get("speed")
                )
                heading = heading if heading is not None else safe_float(
                    raw_loc.get("heading") or raw_loc.get("bearing")
                )
                address = address if address is not None else safe_str(
                    raw_loc.get("address")
                )
                timestamp = timestamp if timestamp is not None else safe_str(
                    raw_loc.get("timestamp")
                )

    if all(
        val is None
        for val in (latitude, longitude, accuracy, speed_mph, heading, address, timestamp)
    ):
        return None

    return VehicleLocation(
        latitude=latitude,
        longitude=longitude,
        accuracy=accuracy,
        speed_mph=speed_mph,
        heading=heading,
        address=address,
        timestamp=timestamp,
    )


def _extract_trip_from_profile(
    item: Any, field_map: dict[str, Any]
) -> TripSummary | None:
    """Extract TripSummary from nested `last_trip` dict or flat map keys."""
    trip_spec = field_map.get("last_trip")
    if isinstance(trip_spec, dict):
        trip_id = safe_str(extract_json_path(item, trip_spec.get("trip_id")))
        distance_miles = safe_float(
            extract_json_path(item, trip_spec.get("distance_miles"))
        )
        duration_seconds = safe_int(
            extract_json_path(item, trip_spec.get("duration_seconds"))
        )
        max_speed_mph = safe_float(
            extract_json_path(item, trip_spec.get("max_speed_mph"))
        )
        avg_mpg = safe_float(extract_json_path(item, trip_spec.get("avg_mpg")))
        started_at = safe_str(extract_json_path(item, trip_spec.get("started_at")))
        ended_at = safe_str(extract_json_path(item, trip_spec.get("ended_at")))
    else:
        trip_id = safe_str(_extract_field(item, field_map, "trip_id"))
        distance_miles = safe_float(
            _extract_field(item, field_map, "last_trip_distance_miles")
        )
        duration_seconds = safe_int(
            _extract_field(item, field_map, "last_trip_duration_seconds")
        )
        max_speed_mph = safe_float(
            _extract_field(item, field_map, "last_trip_max_speed_mph")
        )
        avg_mpg = safe_float(_extract_field(item, field_map, "last_trip_avg_mpg"))
        started_at = safe_str(_extract_field(item, field_map, "last_trip_started_at"))
        ended_at = safe_str(_extract_field(item, field_map, "last_trip_ended_at"))

        if isinstance(trip_spec, str):
            raw_trip = extract_json_path(item, trip_spec)
            if isinstance(raw_trip, dict):
                trip_id = trip_id or safe_str(
                    raw_trip.get("trip_id") or raw_trip.get("id")
                )
                distance_miles = (
                    distance_miles
                    if distance_miles is not None
                    else safe_float(
                        raw_trip.get("distance_miles") or raw_trip.get("distance")
                    )
                )
                duration_seconds = (
                    duration_seconds
                    if duration_seconds is not None
                    else safe_int(
                        raw_trip.get("duration_seconds") or raw_trip.get("duration")
                    )
                )
                max_speed_mph = (
                    max_speed_mph
                    if max_speed_mph is not None
                    else safe_float(
                        raw_trip.get("max_speed_mph") or raw_trip.get("max_speed")
                    )
                )
                avg_mpg = (
                    avg_mpg
                    if avg_mpg is not None
                    else safe_float(
                        raw_trip.get("avg_mpg") or raw_trip.get("mpg")
                    )
                )
                started_at = started_at or safe_str(raw_trip.get("started_at"))
                ended_at = ended_at or safe_str(raw_trip.get("ended_at"))

    if all(
        val is None
        for val in (
            trip_id,
            distance_miles,
            duration_seconds,
            max_speed_mph,
            avg_mpg,
            started_at,
            ended_at,
        )
    ):
        return None

    return TripSummary(
        trip_id=trip_id,
        distance_miles=distance_miles,
        duration_seconds=duration_seconds,
        max_speed_mph=max_speed_mph,
        avg_mpg=avg_mpg,
        started_at=started_at,
        ended_at=ended_at,
    )


def _extract_dtcs_from_profile(
    item: Any, field_map: dict[str, Any]
) -> list[VehicleDTC]:
    """Extract VehicleDTC list using either string path or structured DTC spec."""
    dtc_spec = field_map.get("dtcs")
    if isinstance(dtc_spec, dict):
        dtc_path = dtc_spec.get("path")
        raw_dtcs = extract_json_path(item, dtc_path) if dtc_path else None
        if not isinstance(raw_dtcs, list):
            return normalize_dtcs(raw_dtcs)
        code_path = dtc_spec.get("code", "code")
        desc_path = dtc_spec.get("description", "description")
        sev_path = dtc_spec.get("severity", "severity")
        dtcs: list[VehicleDTC] = []
        for entry in raw_dtcs:
            if isinstance(entry, str) and entry.strip():
                dtcs.append(VehicleDTC(code=entry.strip()))
            elif isinstance(entry, (dict, list)):
                code = safe_str(extract_json_path(entry, code_path))
                if code:
                    dtcs.append(
                        VehicleDTC(
                            code=code,
                            description=safe_str(extract_json_path(entry, desc_path)),
                            severity=safe_str(extract_json_path(entry, sev_path)),
                        )
                    )
        return dtcs
    if isinstance(dtc_spec, (str, list)):
        return normalize_dtcs(extract_json_path(item, dtc_spec))
    return []


def parse_endpoint_profile(
    profile_dict: dict[str, Any], raw_json: Any
) -> list[VehicleState]:
    """Map an arbitrary JSON API response into VehicleState objects declaratively.

    Accepts both ``vehicles_path``/``fields`` (integration default) and
    ``items_path``/``field_map`` (generated by ``tools/har_to_adapter.py``).
    Uses safe dot/index path extraction with zero ``eval``.
    """
    if not isinstance(profile_dict, dict):
        raise SyncUpDriveMappingError("Endpoint profile must be a dictionary")

    collection_path = profile_dict.get("vehicles_path")
    if collection_path is None:
        collection_path = profile_dict.get("items_path")

    if collection_path in (None, "", "$"):
        raw_items = raw_json
    else:
        raw_items = extract_json_path(raw_json, collection_path, default=None)

    if raw_items is None:
        raise SyncUpDriveMappingError(
            f"Collection path {collection_path!r} was not found in API response"
        )

    if isinstance(raw_items, dict):
        items: list[Any] = [raw_items]
    elif isinstance(raw_items, list):
        items = raw_items
    else:
        raise SyncUpDriveMappingError(
            f"Collection path {collection_path!r} did not resolve to a list or object"
        )

    field_map = _get_field_map(profile_dict)
    vehicles: list[VehicleState] = []

    for item in items:
        if not isinstance(item, dict):
            raise SyncUpDriveMappingError(
                "Each vehicle entry in the API response must be a JSON object"
            )

        vin = safe_str(_extract_field(item, field_map, "vin"))
        device_id = safe_str(_extract_field(item, field_map, "device_id"))
        vehicle_id = (
            safe_str(_extract_field(item, field_map, "vehicle_id"))
            or vin
            or device_id
        )
        if not vehicle_id:
            raise SyncUpDriveMappingError(
                "Could not extract vehicle_id (or fallback vin/device_id) from item"
            )

        make = safe_str(_extract_field(item, field_map, "make"))
        model = safe_str(_extract_field(item, field_map, "model"))
        year = safe_int(_extract_field(item, field_map, "year"))

        name = safe_str(_extract_field(item, field_map, "name"))
        if not name:
            parts = [str(p) for p in (year, make, model) if p]
            name = " ".join(parts) if parts else vehicle_id

        location = _extract_location_from_profile(item, field_map)
        speed_mph = safe_float(_extract_field(item, field_map, "speed_mph"))
        if speed_mph is None and location is not None:
            speed_mph = location.speed_mph

        vehicles.append(
            VehicleState(
                vehicle_id=vehicle_id,
                name=name,
                vin=vin,
                make=make,
                model=model,
                year=year,
                device_id=device_id,
                device_model=safe_str(_extract_field(item, field_map, "device_model")),
                location=location,
                fuel_level_pct=safe_float(
                    _extract_field(item, field_map, "fuel_level_pct")
                ),
                battery_voltage=safe_float(
                    _extract_field(item, field_map, "battery_voltage")
                ),
                odometer_miles=safe_float(
                    _extract_field(item, field_map, "odometer_miles")
                ),
                speed_mph=speed_mph,
                ignition_on=safe_bool(_extract_field(item, field_map, "ignition_on")),
                is_parked=safe_bool(_extract_field(item, field_map, "is_parked")),
                is_online=safe_bool(_extract_field(item, field_map, "is_online")),
                check_engine_on=safe_bool(
                    _extract_field(item, field_map, "check_engine_on")
                ),
                low_battery=safe_bool(_extract_field(item, field_map, "low_battery")),
                disturbance_alert=safe_bool(
                    _extract_field(item, field_map, "disturbance_alert")
                ),
                tow_alert=safe_bool(_extract_field(item, field_map, "tow_alert")),
                dtcs=_extract_dtcs_from_profile(item, field_map),
                last_trip=_extract_trip_from_profile(item, field_map),
                signal_strength=safe_int(
                    _extract_field(item, field_map, "signal_strength")
                ),
                last_updated=safe_str(_extract_field(item, field_map, "last_updated"))
                or utc_now_iso(),
                raw_data=dict(item),
            )
        )

    return vehicles


def load_endpoint_profile_from_file(path: str) -> dict[str, Any]:
    """Load and validate an endpoint profile JSON file from disk."""
    profile_path = Path(path).expanduser()
    try:
        content = profile_path.read_text(encoding="utf-8")
    except OSError as err:
        raise SyncUpDriveMappingError(
            f"Unable to read endpoint profile file {path!r}: {err}"
        ) from err

    try:
        data = json.loads(content)
    except json.JSONDecodeError as err:
        raise SyncUpDriveMappingError(
            f"Endpoint profile file {path!r} contains invalid JSON: {err}"
        ) from err

    if not isinstance(data, dict):
        raise SyncUpDriveMappingError(
            f"Endpoint profile file {path!r} must contain a JSON object"
        )
    return data


def _build_url(base_url: str, endpoint: str) -> str:
    """Safely join base_url and endpoint path without fabricating defaults."""
    base = (base_url or "").strip()
    if not base:
        raise SyncUpDriveConnectionError(
            "No base_url configured. Supply your discovered endpoint URL or use demo/webhook mode."
        )
    if not base.startswith(("http://", "https://")):
        raise SyncUpDriveConnectionError(
            "base_url must start with 'http://' or 'https://'"
        )
    ep = (endpoint or "").strip()
    if not ep:
        return base
    if ep.startswith(("http://", "https://")):
        return ep
    return urljoin(base.rstrip("/") + "/", ep.lstrip("/"))


class SyncUpDriveApiClient:
    """Async aiohttp client for configurable SyncUP DRIVE / T-Life REST profiles."""

    def __init__(
        self,
        session: Any,
        *,
        base_url: str,
        vehicles_endpoint: str = "",
        auth_manager: SyncUpDriveAuthManager | None = None,
        headers: dict[str, str] | None = None,
        endpoint_profile: dict[str, Any] | None = None,
        http_method: str = DEFAULT_HTTP_METHOD,
        timeout: float = DEFAULT_REQUEST_TIMEOUT,
        verify_ssl: bool = DEFAULT_VERIFY_SSL,
    ) -> None:
        """Initialize the configurable REST API client."""
        self._session = session
        self._base_url = base_url.strip()
        self._vehicles_endpoint = vehicles_endpoint.strip()
        self._auth_manager = auth_manager
        self._headers = dict(headers) if headers else {}
        self._endpoint_profile = (
            dict(endpoint_profile)
            if endpoint_profile
            else dict(DEFAULT_ENDPOINT_PROFILE)
        )
        self._http_method = (http_method or DEFAULT_HTTP_METHOD).upper()
        self._timeout = timeout
        self._verify_ssl = verify_ssl

    @property
    def url(self) -> str:
        """Return the resolved vehicles endpoint URL."""
        return _build_url(self._base_url, self._vehicles_endpoint)

    async def _build_headers(self, url: str | None = None) -> dict[str, str]:
        """Build request headers combining defaults, custom headers, and auth.

        When ``url`` is given and the auth manager is in T-Life PoP mode, the
        per-request ``x-authorization`` token is computed last, over the final
        header set and the request's path+query, so the signed values match what
        is sent on the wire.
        """
        headers: dict[str, str] = {"Accept": "application/json"}
        headers.update(self._headers)
        if self._auth_manager is not None:
            await self._auth_manager.async_get_access_token(self._session)
            headers.update(self._auth_manager.get_headers())
            if url is not None:
                split = urlsplit(url)
                uri = split.path + (f"?{split.query}" if split.query else "")
                pop = self._auth_manager.build_pop_header(
                    self._http_method, uri, headers
                )
                if pop:
                    headers["x-authorization"] = pop
        return headers

    async def _request_json(self, url: str, *, allow_refresh: bool = True) -> Any:
        """Execute HTTP request with timeout, SSL setting, and single 401 refresh retry."""
        headers = await self._build_headers(url)

        request_kwargs: dict[str, Any] = {"headers": headers}
        if aiohttp is not None:
            request_kwargs["timeout"] = aiohttp.ClientTimeout(total=self._timeout)
            if not self._verify_ssl:
                request_kwargs["ssl"] = False

        requester = self._session.post if self._http_method == "POST" else self._session.get

        try:
            async with requester(url, **request_kwargs) as response:
                status = response.status
                if status in {401, 403}:
                    if (
                        allow_refresh
                        and status == 401
                        and self._auth_manager is not None
                        and self._auth_manager.can_refresh
                    ):
                        await self._auth_manager.async_refresh_token(self._session)
                        return await self._request_json(url, allow_refresh=False)
                    raise SyncUpDriveAuthError(
                        f"API authentication failed (HTTP {status})"
                    )
                if status >= 400:
                    raise SyncUpDriveConnectionError(
                        f"API request failed with HTTP {status}"
                    )
                try:
                    return await response.json(content_type=None)
                except (ValueError, TypeError) as err:
                    raise SyncUpDriveMappingError(
                        f"API response was not valid JSON: {err}"
                    ) from err
        except (SyncUpDriveAuthError, SyncUpDriveConnectionError, SyncUpDriveMappingError):
            raise
        except TimeoutError as err:
            raise SyncUpDriveConnectionError(
                f"API request timed out after {self._timeout}s"
            ) from err
        except Exception as err:
            if aiohttp is not None and isinstance(err, aiohttp.ClientError):
                raise SyncUpDriveConnectionError(f"API network error: {err}") from err
            raise SyncUpDriveConnectionError(f"Unexpected API error: {err}") from err

    async def async_fetch_vehicles(self) -> dict[str, VehicleState]:
        """Fetch and map vehicle states from the configured REST endpoint."""
        url = self.url
        raw_json = await self._request_json(url)
        vehicles = parse_endpoint_profile(self._endpoint_profile, raw_json)
        return {vehicle.vehicle_id: vehicle for vehicle in vehicles}

    async def async_test_connection(self) -> dict[str, VehicleState]:
        """Validate connectivity, authentication, and profile mapping."""
        return await self.async_fetch_vehicles()


class DemoVehicleClient:
    """Built-in demo data provider with 2 sample vehicles for instant verification."""

    def __init__(self, *, simulate: bool = True) -> None:
        """Initialize the demo provider."""
        self._simulate = simulate
        self._tick = 0

    def fetch_vehicles(self) -> dict[str, VehicleState]:
        """Return realistic mock telemetry for two sample vehicles."""
        now = utc_now_iso()
        tick = self._tick
        if self._simulate:
            self._tick += 1

        # Vehicle 1: Family SUV (stationary parked at home unless simulating movement)
        suv_driving = self._simulate and (tick % 4 in {1, 2})
        suv_angle = tick * 0.25
        suv_lat = round(37.7749 + (0.008 * math.sin(suv_angle) if suv_driving else 0.0), 6)
        suv_lon = round(-122.4194 + (0.008 * math.cos(suv_angle) if suv_driving else 0.0), 6)
        suv_speed = round(28.0 + 6.0 * math.sin(suv_angle), 1) if suv_driving else 0.0
        suv_heading = round((suv_angle * 57.2958) % 360.0, 1) if suv_driving else 180.0
        suv_fuel = round(max(15.0, 72.5 - (tick % 30) * 0.3), 1)
        suv_odo = round(24318.4 + tick * (0.4 if suv_driving else 0.0), 1)
        suv_battery = round(14.15 if suv_driving else 12.64, 2)

        suv = VehicleState(
            vehicle_id="demo_vehicle_1",
            name="Family SUV",
            vin="DEMO1HGBH41JXMN109",
            make="Toyota",
            model="Highlander",
            year=2023,
            device_id="demo-sd7000t1-001",
            device_model="SD-7000T1",
            location=VehicleLocation(
                latitude=suv_lat,
                longitude=suv_lon,
                accuracy=8.0,
                speed_mph=suv_speed,
                heading=suv_heading,
                address="123 Demo Way, San Francisco, CA" if not suv_driving else "In transit",
                timestamp=now,
            ),
            fuel_level_pct=suv_fuel,
            battery_voltage=suv_battery,
            odometer_miles=suv_odo,
            speed_mph=suv_speed,
            ignition_on=suv_driving,
            is_parked=not suv_driving,
            is_online=True,
            check_engine_on=False,
            low_battery=False,
            disturbance_alert=False,
            tow_alert=False,
            dtcs=[],
            last_trip=TripSummary(
                trip_id="demo_trip_101",
                distance_miles=12.4,
                duration_seconds=1680,
                max_speed_mph=58.2,
                avg_mpg=26.4,
                started_at="2026-12-23T17:15:00+00:00",
                ended_at="2026-12-23T17:43:00+00:00",
            ),
            signal_strength=85,
            last_updated=now,
            raw_data={"source": "demo", "tick": tick},
        )

        # Vehicle 2: Commuter Sedan (sample DTC & lower battery voltage warning scenario)
        sedan_driving = self._simulate and (tick % 3 == 0)
        sedan_angle = tick * 0.35 + 1.1
        sedan_lat = round(
            37.7897 + (0.005 * math.cos(sedan_angle) if sedan_driving else 0.0), 6
        )
        sedan_lon = round(
            -122.4014 + (0.005 * math.sin(sedan_angle) if sedan_driving else 0.0), 6
        )
        sedan_speed = (
            round(34.0 + 8.0 * math.cos(sedan_angle), 1) if sedan_driving else 0.0
        )
        sedan_fuel = round(max(10.0, 28.0 - (tick % 20) * 0.2), 1)
        sedan_odo = round(41892.7 + tick * (0.5 if sedan_driving else 0.0), 1)
        sedan_battery = round(13.85 if sedan_driving else 11.78, 2)

        sedan = VehicleState(
            vehicle_id="demo_vehicle_2",
            name="Commuter Sedan",
            vin="DEMO2JTDKN3DU5A012",
            make="Honda",
            model="Civic",
            year=2021,
            device_id="demo-sd7000t1-002",
            device_model="SD-7000T1",
            location=VehicleLocation(
                latitude=sedan_lat,
                longitude=sedan_lon,
                accuracy=12.0,
                speed_mph=sedan_speed,
                heading=round((sedan_angle * 57.2958) % 360.0, 1),
                address="456 Sample Ave, San Francisco, CA"
                if not sedan_driving
                else "Market St Corridor",
                timestamp=now,
            ),
            fuel_level_pct=sedan_fuel,
            battery_voltage=sedan_battery,
            odometer_miles=sedan_odo,
            speed_mph=sedan_speed,
            ignition_on=sedan_driving,
            is_parked=not sedan_driving,
            is_online=True,
            check_engine_on=True,
            low_battery=not sedan_driving,
            disturbance_alert=False,
            tow_alert=False,
            dtcs=[
                VehicleDTC(
                    code="P0420",
                    description="Catalyst System Efficiency Below Threshold (Bank 1)",
                    severity="warning",
                )
            ],
            last_trip=TripSummary(
                trip_id="demo_trip_204",
                distance_miles=8.7,
                duration_seconds=1260,
                max_speed_mph=49.5,
                avg_mpg=33.1,
                started_at="2026-12-23T15:05:00+00:00",
                ended_at="2026-12-23T15:26:00+00:00",
            ),
            signal_strength=72,
            last_updated=now,
            raw_data={"source": "demo", "tick": tick},
        )

        return {
            suv.vehicle_id: suv,
            sedan.vehicle_id: sedan,
        }
