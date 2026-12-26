"""Data models and payload normalization helpers for SyncUP DRIVE."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class VehicleLocation:
    """Geographic location for a vehicle."""

    latitude: float | None = None
    longitude: float | None = None
    accuracy: float | None = None
    speed_mph: float | None = None
    heading: float | None = None
    address: str | None = None
    timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize location to a plain dictionary."""
        return asdict(self)


@dataclass
class VehicleDTC:
    """Diagnostic trouble code reported by the vehicle."""

    code: str
    description: str | None = None
    severity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize DTC to a plain dictionary."""
        return asdict(self)


@dataclass
class TripSummary:
    """Summary of the most recent recorded trip."""

    trip_id: str | None = None
    distance_miles: float | None = None
    duration_seconds: int | None = None
    max_speed_mph: float | None = None
    avg_mpg: float | None = None
    started_at: str | None = None
    ended_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize trip summary to a plain dictionary."""
        return asdict(self)


@dataclass
class VehicleState:
    """Normalized vehicle state shared across coordinator and HA entities."""

    vehicle_id: str
    name: str
    vin: str | None = None
    make: str | None = None
    model: str | None = None
    year: int | None = None
    device_id: str | None = None
    device_model: str | None = None
    location: VehicleLocation | None = None
    fuel_level_pct: float | None = None
    battery_voltage: float | None = None
    odometer_miles: float | None = None
    speed_mph: float | None = None
    ignition_on: bool | None = None
    is_parked: bool | None = None
    is_online: bool | None = None
    check_engine_on: bool | None = None
    low_battery: bool | None = None
    disturbance_alert: bool | None = None
    tow_alert: bool | None = None
    dtcs: list[VehicleDTC] = field(default_factory=list)
    last_trip: TripSummary | None = None
    signal_strength: int | None = None
    last_updated: str | None = None
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize vehicle state to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VehicleState:
        """Restore a VehicleState from a serialized dictionary."""
        return normalize_vehicle_payload(data)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(tz=timezone.utc).isoformat()


def safe_float(value: Any) -> float | None:
    """Safely coerce a value to float, returning None if impossible."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            return float(cleaned)
        except ValueError:
            return None
    return None


def safe_int(value: Any) -> int | None:
    """Safely coerce a value to int, returning None if impossible."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(round(value))
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            return int(float(cleaned))
        except ValueError:
            return None
    return None


def safe_bool(value: Any) -> bool | None:
    """Safely coerce common boolean representations to bool."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on", "active", "enabled"}:
            return True
        if lowered in {"false", "0", "no", "off", "inactive", "disabled"}:
            return False
    return None


def safe_str(value: Any) -> str | None:
    """Safely coerce a value to a stripped non-empty string."""
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text if text else None


def normalize_dtcs(raw_dtcs: Any) -> list[VehicleDTC]:
    """Normalize DTC lists, dicts, or comma-separated strings."""
    if raw_dtcs is None:
        return []

    if isinstance(raw_dtcs, str):
        items: list[Any] = [part.strip() for part in raw_dtcs.split(",") if part.strip()]
    elif isinstance(raw_dtcs, dict):
        items = [raw_dtcs]
    elif isinstance(raw_dtcs, list):
        items = raw_dtcs
    else:
        return []

    dtcs: list[VehicleDTC] = []
    for item in items:
        if isinstance(item, VehicleDTC):
            dtcs.append(item)
        elif isinstance(item, str):
            code = item.strip()
            if code:
                dtcs.append(VehicleDTC(code=code))
        elif isinstance(item, dict):
            code = safe_str(
                item.get("code")
                or item.get("dtc_code")
                or item.get("id")
                or item.get("fault_code")
            )
            if code:
                dtcs.append(
                    VehicleDTC(
                        code=code,
                        description=safe_str(
                            item.get("description")
                            or item.get("desc")
                            or item.get("message")
                        ),
                        severity=safe_str(item.get("severity") or item.get("level")),
                    )
                )
    return dtcs


def _first_present(data: dict[str, Any], *keys: str) -> Any:
    """Return the first key present in data with a non-None value."""
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def normalize_location(payload: dict[str, Any]) -> VehicleLocation | None:
    """Extract VehicleLocation from nested or flat payload fields."""
    nested = payload.get("location")
    src = nested if isinstance(nested, dict) else {}

    latitude = safe_float(
        _first_present(src, "latitude", "lat")
        if _first_present(src, "latitude", "lat") is not None
        else _first_present(payload, "latitude", "lat")
    )
    longitude = safe_float(
        _first_present(src, "longitude", "lon", "lng")
        if _first_present(src, "longitude", "lon", "lng") is not None
        else _first_present(payload, "longitude", "lon", "lng")
    )
    accuracy = safe_float(
        _first_present(src, "accuracy", "gps_accuracy")
        if _first_present(src, "accuracy", "gps_accuracy") is not None
        else _first_present(payload, "accuracy", "gps_accuracy")
    )
    speed_mph = safe_float(
        _first_present(src, "speed_mph", "speed")
        if _first_present(src, "speed_mph", "speed") is not None
        else _first_present(payload, "speed_mph", "speed")
    )
    heading = safe_float(
        _first_present(src, "heading", "bearing", "course")
        if _first_present(src, "heading", "bearing", "course") is not None
        else _first_present(payload, "heading", "bearing", "course")
    )
    address = safe_str(
        _first_present(src, "address", "formatted_address", "street_address")
        if _first_present(src, "address", "formatted_address", "street_address")
        is not None
        else _first_present(payload, "address", "formatted_address", "street_address")
    )
    timestamp = safe_str(
        _first_present(src, "timestamp", "time", "updated_at")
        if _first_present(src, "timestamp", "time", "updated_at") is not None
        else _first_present(payload, "location_timestamp", "gps_timestamp")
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


def normalize_trip(payload: dict[str, Any]) -> TripSummary | None:
    """Extract TripSummary from nested or flat payload fields."""
    raw_trip = _first_present(payload, "last_trip", "trip")
    src = raw_trip if isinstance(raw_trip, dict) else {}

    trip_id = safe_str(
        _first_present(src, "trip_id", "id")
        if _first_present(src, "trip_id", "id") is not None
        else payload.get("trip_id")
    )
    distance_miles = safe_float(
        _first_present(src, "distance_miles", "distance")
        if _first_present(src, "distance_miles", "distance") is not None
        else _first_present(payload, "last_trip_distance_miles", "trip_distance_miles")
    )
    duration_seconds = safe_int(
        _first_present(src, "duration_seconds", "duration")
        if _first_present(src, "duration_seconds", "duration") is not None
        else _first_present(
            payload, "last_trip_duration_seconds", "trip_duration_seconds"
        )
    )
    max_speed_mph = safe_float(
        _first_present(src, "max_speed_mph", "max_speed")
        if _first_present(src, "max_speed_mph", "max_speed") is not None
        else _first_present(payload, "last_trip_max_speed_mph", "trip_max_speed_mph")
    )
    avg_mpg = safe_float(
        _first_present(src, "avg_mpg", "mpg", "average_mpg")
        if _first_present(src, "avg_mpg", "mpg", "average_mpg") is not None
        else _first_present(payload, "last_trip_avg_mpg", "trip_avg_mpg")
    )
    started_at = safe_str(
        _first_present(src, "started_at", "start_time")
        if _first_present(src, "started_at", "start_time") is not None
        else payload.get("trip_started_at")
    )
    ended_at = safe_str(
        _first_present(src, "ended_at", "end_time")
        if _first_present(src, "ended_at", "end_time") is not None
        else payload.get("trip_ended_at")
    )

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


def normalize_vehicle_payload(
    payload: dict[str, Any],
    *,
    default_vehicle_id: str | None = None,
    default_name: str | None = None,
) -> VehicleState:
    """Normalize a VehicleState-compatible or flat telemetry payload.

    Accepts nested VehicleState dicts as well as flat webhook/service payloads
    (e.g. ``lat``, ``lon``, ``fuel``, ``battery``, ``odometer``, ``dtc``).
    """
    if not isinstance(payload, dict):
        raise ValueError("Vehicle payload must be a dictionary")

    vehicle_id = (
        safe_str(_first_present(payload, "vehicle_id", "id", "vin", "device_id"))
        or default_vehicle_id
    )
    if not vehicle_id:
        raise ValueError(
            "Vehicle payload must include 'vehicle_id', 'id', 'vin', or 'device_id'"
        )

    name = (
        safe_str(_first_present(payload, "name", "nickname", "label"))
        or default_name
        or vehicle_id
    )

    location = normalize_location(payload)
    speed_mph = safe_float(_first_present(payload, "speed_mph", "speed"))
    if speed_mph is None and location is not None:
        speed_mph = location.speed_mph

    raw_dtcs_present = any(k in payload for k in ("dtcs", "dtc", "fault_codes"))
    dtcs = (
        normalize_dtcs(_first_present(payload, "dtcs", "dtc", "fault_codes"))
        if raw_dtcs_present
        else []
    )

    raw_data_value = payload.get("raw_data")
    raw_data = dict(raw_data_value) if isinstance(raw_data_value, dict) else dict(payload)

    return VehicleState(
        vehicle_id=vehicle_id,
        name=name,
        vin=safe_str(payload.get("vin")),
        make=safe_str(payload.get("make")),
        model=safe_str(payload.get("model")),
        year=safe_int(payload.get("year")),
        device_id=safe_str(payload.get("device_id")),
        device_model=safe_str(payload.get("device_model")),
        location=location,
        fuel_level_pct=safe_float(
            _first_present(payload, "fuel_level_pct", "fuel_level", "fuel")
        ),
        battery_voltage=safe_float(
            _first_present(payload, "battery_voltage", "battery", "voltage")
        ),
        odometer_miles=safe_float(
            _first_present(payload, "odometer_miles", "odometer", "mileage")
        ),
        speed_mph=speed_mph,
        ignition_on=safe_bool(_first_present(payload, "ignition_on", "ignition")),
        is_parked=safe_bool(_first_present(payload, "is_parked", "parked")),
        is_online=safe_bool(_first_present(payload, "is_online", "online", "connected")),
        check_engine_on=safe_bool(
            _first_present(payload, "check_engine_on", "check_engine", "mil")
        ),
        low_battery=safe_bool(payload.get("low_battery")),
        disturbance_alert=safe_bool(
            _first_present(payload, "disturbance_alert", "disturbance")
        ),
        tow_alert=safe_bool(_first_present(payload, "tow_alert", "tow")),
        dtcs=dtcs,
        last_trip=normalize_trip(payload),
        signal_strength=safe_int(
            _first_present(payload, "signal_strength", "signal", "rssi")
        ),
        last_updated=safe_str(
            _first_present(payload, "last_updated", "updated_at", "timestamp")
        )
        or utc_now_iso(),
        raw_data=raw_data,
    )


def _merge_location(
    existing: VehicleLocation | None, patch: VehicleLocation | None
) -> VehicleLocation | None:
    """Merge non-None fields from patch location into existing location."""
    if patch is None:
        return existing
    if existing is None:
        return patch
    return VehicleLocation(
        latitude=patch.latitude if patch.latitude is not None else existing.latitude,
        longitude=(
            patch.longitude if patch.longitude is not None else existing.longitude
        ),
        accuracy=patch.accuracy if patch.accuracy is not None else existing.accuracy,
        speed_mph=(
            patch.speed_mph if patch.speed_mph is not None else existing.speed_mph
        ),
        heading=patch.heading if patch.heading is not None else existing.heading,
        address=patch.address if patch.address is not None else existing.address,
        timestamp=(
            patch.timestamp if patch.timestamp is not None else existing.timestamp
        ),
    )


def _merge_trip(
    existing: TripSummary | None, patch: TripSummary | None
) -> TripSummary | None:
    """Merge non-None fields from patch trip into existing trip."""
    if patch is None:
        return existing
    if existing is None:
        return patch
    return TripSummary(
        trip_id=patch.trip_id if patch.trip_id is not None else existing.trip_id,
        distance_miles=(
            patch.distance_miles
            if patch.distance_miles is not None
            else existing.distance_miles
        ),
        duration_seconds=(
            patch.duration_seconds
            if patch.duration_seconds is not None
            else existing.duration_seconds
        ),
        max_speed_mph=(
            patch.max_speed_mph
            if patch.max_speed_mph is not None
            else existing.max_speed_mph
        ),
        avg_mpg=patch.avg_mpg if patch.avg_mpg is not None else existing.avg_mpg,
        started_at=(
            patch.started_at if patch.started_at is not None else existing.started_at
        ),
        ended_at=patch.ended_at if patch.ended_at is not None else existing.ended_at,
    )


def merge_vehicle_state(
    existing: VehicleState | None,
    patch: VehicleState,
    *,
    replace_dtcs: bool = False,
    preserve_name_if_default: bool = True,
) -> VehicleState:
    """Merge a partial VehicleState update into an existing VehicleState."""
    if existing is None:
        return patch

    merged_name = patch.name
    if preserve_name_if_default and patch.name == patch.vehicle_id and existing.name:
        merged_name = existing.name

    merged_dtcs = patch.dtcs if (replace_dtcs or patch.dtcs) else existing.dtcs

    merged_raw = dict(existing.raw_data)
    merged_raw.update(patch.raw_data)

    return VehicleState(
        vehicle_id=existing.vehicle_id,
        name=merged_name,
        vin=patch.vin if patch.vin is not None else existing.vin,
        make=patch.make if patch.make is not None else existing.make,
        model=patch.model if patch.model is not None else existing.model,
        year=patch.year if patch.year is not None else existing.year,
        device_id=patch.device_id if patch.device_id is not None else existing.device_id,
        device_model=(
            patch.device_model
            if patch.device_model is not None
            else existing.device_model
        ),
        location=_merge_location(existing.location, patch.location),
        fuel_level_pct=(
            patch.fuel_level_pct
            if patch.fuel_level_pct is not None
            else existing.fuel_level_pct
        ),
        battery_voltage=(
            patch.battery_voltage
            if patch.battery_voltage is not None
            else existing.battery_voltage
        ),
        odometer_miles=(
            patch.odometer_miles
            if patch.odometer_miles is not None
            else existing.odometer_miles
        ),
        speed_mph=patch.speed_mph if patch.speed_mph is not None else existing.speed_mph,
        ignition_on=(
            patch.ignition_on if patch.ignition_on is not None else existing.ignition_on
        ),
        is_parked=patch.is_parked if patch.is_parked is not None else existing.is_parked,
        is_online=patch.is_online if patch.is_online is not None else existing.is_online,
        check_engine_on=(
            patch.check_engine_on
            if patch.check_engine_on is not None
            else existing.check_engine_on
        ),
        low_battery=(
            patch.low_battery if patch.low_battery is not None else existing.low_battery
        ),
        disturbance_alert=(
            patch.disturbance_alert
            if patch.disturbance_alert is not None
            else existing.disturbance_alert
        ),
        tow_alert=patch.tow_alert if patch.tow_alert is not None else existing.tow_alert,
        dtcs=merged_dtcs,
        last_trip=_merge_trip(existing.last_trip, patch.last_trip),
        signal_strength=(
            patch.signal_strength
            if patch.signal_strength is not None
            else existing.signal_strength
        ),
        last_updated=patch.last_updated or utc_now_iso(),
        raw_data=merged_raw,
    )
