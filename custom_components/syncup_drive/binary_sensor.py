"""Binary sensor platform for SyncUP DRIVE vehicle states and alerts."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import SyncUpDriveConfigEntry, SyncUpDriveCoordinator
from .entity import SyncUpDriveEntity
from .models import VehicleState

PARALLEL_UPDATES = 0


def _check_engine_attrs(vehicle: VehicleState) -> dict[str, Any]:
    """Return active DTC summary attributes for the check engine sensor."""
    dtcs = vehicle.dtcs or []
    return {
        "dtc_count": len(dtcs),
        "codes": [dtc.code for dtc in dtcs],
    }


@dataclass(frozen=True, kw_only=True)
class SyncUpDriveBinarySensorEntityDescription(BinarySensorEntityDescription):
    """Describes a SyncUP DRIVE binary sensor entity."""

    value_fn: Callable[[VehicleState], bool | None]
    attrs_fn: Callable[[VehicleState], dict[str, Any]] | None = None


BINARY_SENSOR_DESCRIPTIONS: tuple[SyncUpDriveBinarySensorEntityDescription, ...] = (
    SyncUpDriveBinarySensorEntityDescription(
        key="ignition",
        translation_key="ignition",
        name="Ignition",
        device_class=BinarySensorDeviceClass.RUNNING,
        icon="mdi:engine",
        value_fn=lambda v: v.ignition_on,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="parked",
        translation_key="parked",
        name="Parked",
        icon="mdi:car-brake-parking",
        value_fn=lambda v: v.is_parked,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="online",
        translation_key="online",
        name="Connected",
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda v: v.is_online,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="check_engine",
        translation_key="check_engine",
        name="Check Engine Light",
        device_class=BinarySensorDeviceClass.PROBLEM,
        icon="mdi:engine-outline",
        value_fn=lambda v: v.check_engine_on,
        attrs_fn=_check_engine_attrs,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="low_battery",
        translation_key="low_battery",
        name="Low Battery",
        device_class=BinarySensorDeviceClass.BATTERY,
        value_fn=lambda v: v.low_battery,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="disturbance_alert",
        translation_key="disturbance_alert",
        name="Disturbance Alert",
        device_class=BinarySensorDeviceClass.TAMPER,
        value_fn=lambda v: v.disturbance_alert,
    ),
    SyncUpDriveBinarySensorEntityDescription(
        key="tow_alert",
        translation_key="tow_alert",
        name="Tow Alert",
        device_class=BinarySensorDeviceClass.MOTION,
        icon="mdi:tow-truck",
        value_fn=lambda v: v.tow_alert,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SyncUpDriveConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up SyncUP DRIVE binary sensor entities from a config entry."""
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
        entities = [
            SyncUpDriveBinarySensor(coordinator, vehicle_id, description)
            for vehicle_id in new_vehicle_ids
            for description in BINARY_SENSOR_DESCRIPTIONS
        ]
        async_add_entities(entities)

    _async_add_new_vehicles()
    entry.async_on_unload(coordinator.async_add_listener(_async_add_new_vehicles))


class SyncUpDriveBinarySensor(SyncUpDriveEntity, BinarySensorEntity):
    """Binary sensor entity representing a vehicle status or alert."""

    entity_description: SyncUpDriveBinarySensorEntityDescription

    def __init__(
        self,
        coordinator: SyncUpDriveCoordinator,
        vehicle_id: str,
        description: SyncUpDriveBinarySensorEntityDescription,
    ) -> None:
        """Initialize the vehicle binary sensor."""
        super().__init__(coordinator, vehicle_id)
        self.entity_description = description
        self._attr_unique_id = f"{vehicle_id}_{description.key}"

    @property
    def is_on(self) -> bool | None:
        """Return True if the binary sensor is active, False otherwise, or None if unknown."""
        vehicle = self.vehicle
        if vehicle is None:
            return None
        value = self.entity_description.value_fn(vehicle)
        if value is None:
            return None
        return bool(value)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return optional extra state attributes for the binary sensor."""
        vehicle = self.vehicle
        if vehicle is None or self.entity_description.attrs_fn is None:
            return {}
        return self.entity_description.attrs_fn(vehicle)
