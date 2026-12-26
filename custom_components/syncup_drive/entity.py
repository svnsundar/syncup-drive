"""Base entity and shared helpers for the SyncUP DRIVE integration."""

from __future__ import annotations

from datetime import UTC, datetime
import math
from typing import Any

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import SyncUpDriveCoordinator
from .models import VehicleState


def safe_float(value: Any) -> float | None:
    """Safely convert a value to float, returning None for invalid values."""
    if value is None or isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(result):
        return None
    return result


def safe_int(value: Any) -> int | None:
    """Safely convert a value to int, returning None for invalid values."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        float_val = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(float_val):
        return None
    return int(round(float_val))


def parse_iso_datetime(value: str | datetime | None) -> datetime | None:
    """Parse an ISO 8601 timestamp into a timezone-aware UTC/offset datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


def _extract_version_string(vehicle: VehicleState, keys: tuple[str, ...]) -> str | None:
    """Extract an optional firmware/hardware version string from VehicleState."""
    for key in keys:
        value = getattr(vehicle, key, None)
        if value is not None and str(value).strip():
            return str(value).strip()
    raw = vehicle.raw_data if isinstance(vehicle.raw_data, dict) else {}
    for key in keys:
        value = raw.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


class SyncUpDriveEntity(CoordinatorEntity[SyncUpDriveCoordinator]):
    """Base class for SyncUP DRIVE vehicle entities."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: SyncUpDriveCoordinator, vehicle_id: str) -> None:
        """Initialize the base entity for a specific vehicle."""
        super().__init__(coordinator)
        self._vehicle_id = vehicle_id

    @property
    def vehicle(self) -> VehicleState | None:
        """Return the current VehicleState for this entity's vehicle."""
        if not self.coordinator.data:
            return None
        return self.coordinator.data.get(self._vehicle_id)

    @property
    def available(self) -> bool:
        """Return True if the coordinator succeeded and this vehicle is present."""
        return bool(super().available and self.vehicle is not None)

    @property
    def device_info(self) -> DeviceInfo:
        """Return device registry metadata for this vehicle."""
        vehicle = self.vehicle
        if vehicle is None:
            return DeviceInfo(
                identifiers={(DOMAIN, self._vehicle_id)},
                name=f"SyncUP DRIVE {self._vehicle_id}",
                manufacturer="T-Mobile SyncUP",
                model="SyncUP DRIVE",
            )

        model = (
            f"{vehicle.year or ''} {vehicle.model or vehicle.device_model or 'SyncUP DRIVE'}"
        ).strip()
        info = DeviceInfo(
            identifiers={(DOMAIN, vehicle.vehicle_id)},
            name=vehicle.name or f"SyncUP DRIVE {vehicle.vehicle_id}",
            manufacturer=vehicle.make or "T-Mobile SyncUP",
            model=model,
        )

        sw_version = _extract_version_string(
            vehicle, ("sw_version", "firmware_version", "firmware")
        )
        if sw_version:
            info["sw_version"] = sw_version

        hw_version = _extract_version_string(
            vehicle, ("hw_version", "hardware_version", "device_model")
        )
        if hw_version:
            info["hw_version"] = hw_version

        if vehicle.device_id:
            info["serial_number"] = vehicle.device_id

        return info
