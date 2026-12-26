"""Device tracker platform for SyncUP DRIVE vehicles."""

from __future__ import annotations

from typing import Any

from homeassistant.components.device_tracker import SourceType
from homeassistant.components.device_tracker.config_entry import TrackerEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import SyncUpDriveConfigEntry, SyncUpDriveCoordinator
from .entity import SyncUpDriveEntity, safe_float

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SyncUpDriveConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up SyncUP DRIVE device tracker entities from a config entry."""
    coordinator = entry.runtime_data
    known_vehicles: set[str] = set()

    @callback
    def _async_add_new_vehicles() -> None:
        if not coordinator.data:
            return
        new_vehicle_ids = [
            vehicle_id
            for vehicle_id in coordinator.data
            if vehicle_id not in known_vehicles
        ]
        if not new_vehicle_ids:
            return
        known_vehicles.update(new_vehicle_ids)
        async_add_entities(
            SyncUpDriveTracker(coordinator, vehicle_id)
            for vehicle_id in new_vehicle_ids
        )

    _async_add_new_vehicles()
    entry.async_on_unload(coordinator.async_add_listener(_async_add_new_vehicles))


class SyncUpDriveTracker(SyncUpDriveEntity, TrackerEntity):
    """GPS tracker entity representing a SyncUP DRIVE vehicle's location."""

    _attr_name = None
    _attr_source_type = SourceType.GPS

    def __init__(self, coordinator: SyncUpDriveCoordinator, vehicle_id: str) -> None:
        """Initialize the vehicle GPS tracker entity."""
        super().__init__(coordinator, vehicle_id)
        self._attr_unique_id = f"{vehicle_id}_location"

    @property
    def source_type(self) -> SourceType:
        """Return the source type of the tracker."""
        return SourceType.GPS

    @property
    def icon(self) -> str:
        """Return a dynamic icon reflecting online connectivity."""
        vehicle = self.vehicle
        if vehicle is not None and vehicle.is_online is True:
            return "mdi:car-connected"
        return "mdi:car"

    @property
    def latitude(self) -> float | None:
        """Return latitude value of the vehicle."""
        vehicle = self.vehicle
        if vehicle is None or vehicle.location is None:
            return None
        return safe_float(vehicle.location.latitude)

    @property
    def longitude(self) -> float | None:
        """Return longitude value of the vehicle."""
        vehicle = self.vehicle
        if vehicle is None or vehicle.location is None:
            return None
        return safe_float(vehicle.location.longitude)

    @property
    def location_accuracy(self) -> float:
        """Return GPS accuracy in meters (0.0 when unavailable)."""
        vehicle = self.vehicle
        if vehicle is None or vehicle.location is None:
            return 0.0
        accuracy = safe_float(vehicle.location.accuracy)
        if accuracy is None or accuracy < 0:
            return 0.0
        return accuracy

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return additional vehicle location and identification attributes."""
        vehicle = self.vehicle
        if vehicle is None:
            return {}

        location = vehicle.location
        speed = vehicle.speed_mph
        if speed is None and location is not None:
            speed = location.speed_mph

        return {
            "speed_mph": safe_float(speed),
            "heading": safe_float(location.heading) if location is not None else None,
            "address": location.address if location is not None else None,
            "location_timestamp": location.timestamp if location is not None else None,
            "vin": vehicle.vin,
            "device_id": vehicle.device_id,
            "last_updated": vehicle.last_updated,
        }
