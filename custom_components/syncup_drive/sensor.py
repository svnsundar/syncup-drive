"""Sensor platform for SyncUP DRIVE vehicle telemetry."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    EntityCategory,
    UnitOfElectricPotential,
    UnitOfLength,
    UnitOfSpeed,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.typing import StateType

from .coordinator import SyncUpDriveConfigEntry, SyncUpDriveCoordinator
from .entity import SyncUpDriveEntity, parse_iso_datetime, safe_float, safe_int
from .models import VehicleState

PARALLEL_UPDATES = 0


def _dtc_attrs(vehicle: VehicleState) -> dict[str, Any]:
    """Return structured diagnostic trouble code details."""
    dtcs = vehicle.dtcs or []
    return {
        "codes": [dtc.code for dtc in dtcs],
        "dtcs": [
            {
                "code": dtc.code,
                "description": dtc.description,
                "severity": dtc.severity,
            }
            for dtc in dtcs
        ],
    }


def _last_trip_attrs(vehicle: VehicleState) -> dict[str, Any]:
    """Return metadata attributes for the most recent trip."""
    trip = vehicle.last_trip
    if trip is None:
        return {}
    return {
        "trip_id": trip.trip_id,
        "started_at": trip.started_at,
        "ended_at": trip.ended_at,
    }


def _location_attrs(vehicle: VehicleState) -> dict[str, Any]:
    """Return coordinates and timestamp alongside the resolved address."""
    location = vehicle.location
    if location is None:
        return {}
    return {
        "latitude": safe_float(location.latitude),
        "longitude": safe_float(location.longitude),
        "timestamp": location.timestamp,
    }


def _speed_mph(vehicle: VehicleState) -> float | None:
    """Return vehicle speed, falling back to the location snapshot."""
    if vehicle.speed_mph is not None:
        return safe_float(vehicle.speed_mph)
    if vehicle.location is not None:
        return safe_float(vehicle.location.speed_mph)
    return None


@dataclass(frozen=True, kw_only=True)
class SyncUpDriveSensorEntityDescription(SensorEntityDescription):
    """Describes a SyncUP DRIVE sensor entity."""

    value_fn: Callable[[VehicleState], StateType | datetime]
    attrs_fn: Callable[[VehicleState], dict[str, Any]] | None = None


SENSOR_DESCRIPTIONS: tuple[SyncUpDriveSensorEntityDescription, ...] = (
    SyncUpDriveSensorEntityDescription(
        key="fuel_level",
        translation_key="fuel_level",
        name="Fuel Level",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:gas-station",
        suggested_display_precision=1,
        value_fn=lambda v: safe_float(v.fuel_level_pct),
    ),
    SyncUpDriveSensorEntityDescription(
        key="battery_voltage",
        translation_key="battery_voltage",
        name="Battery Voltage",
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        device_class=SensorDeviceClass.VOLTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda v: safe_float(v.battery_voltage),
    ),
    SyncUpDriveSensorEntityDescription(
        key="odometer",
        translation_key="odometer",
        name="Odometer",
        native_unit_of_measurement=UnitOfLength.MILES,
        device_class=SensorDeviceClass.DISTANCE,
        state_class=SensorStateClass.TOTAL_INCREASING,
        suggested_display_precision=1,
        value_fn=lambda v: safe_float(v.odometer_miles),
    ),
    SyncUpDriveSensorEntityDescription(
        key="speed",
        translation_key="speed",
        name="Speed",
        native_unit_of_measurement=UnitOfSpeed.MILES_PER_HOUR,
        device_class=SensorDeviceClass.SPEED,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        value_fn=_speed_mph,
    ),
    SyncUpDriveSensorEntityDescription(
        key="dtc_count",
        translation_key="dtc_count",
        name="Diagnostic Trouble Codes",
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:engine-outline",
        value_fn=lambda v: len(v.dtcs) if v.dtcs is not None else 0,
        attrs_fn=_dtc_attrs,
    ),
    SyncUpDriveSensorEntityDescription(
        key="last_trip_distance",
        translation_key="last_trip_distance",
        name="Last Trip Distance",
        native_unit_of_measurement=UnitOfLength.MILES,
        device_class=SensorDeviceClass.DISTANCE,
        suggested_display_precision=1,
        icon="mdi:map-marker-distance",
        value_fn=lambda v: (
            safe_float(v.last_trip.distance_miles)
            if v.last_trip is not None
            else None
        ),
        attrs_fn=_last_trip_attrs,
    ),
    SyncUpDriveSensorEntityDescription(
        key="last_trip_duration",
        translation_key="last_trip_duration",
        name="Last Trip Duration",
        native_unit_of_measurement=UnitOfTime.SECONDS,
        device_class=SensorDeviceClass.DURATION,
        suggested_display_precision=0,
        icon="mdi:timer-outline",
        value_fn=lambda v: (
            safe_int(v.last_trip.duration_seconds)
            if v.last_trip is not None
            else None
        ),
    ),
    SyncUpDriveSensorEntityDescription(
        key="last_trip_max_speed",
        translation_key="last_trip_max_speed",
        name="Last Trip Max Speed",
        native_unit_of_measurement=UnitOfSpeed.MILES_PER_HOUR,
        device_class=SensorDeviceClass.SPEED,
        suggested_display_precision=0,
        icon="mdi:speedometer",
        value_fn=lambda v: (
            safe_float(v.last_trip.max_speed_mph)
            if v.last_trip is not None
            else None
        ),
    ),
    SyncUpDriveSensorEntityDescription(
        key="last_trip_avg_mpg",
        translation_key="last_trip_avg_mpg",
        name="Last Trip Average MPG",
        native_unit_of_measurement="mpg",
        icon="mdi:fuel",
        suggested_display_precision=1,
        value_fn=lambda v: (
            safe_float(v.last_trip.avg_mpg) if v.last_trip is not None else None
        ),
    ),
    SyncUpDriveSensorEntityDescription(
        key="signal_strength",
        translation_key="signal_strength",
        name="Signal Strength",
        entity_category=EntityCategory.DIAGNOSTIC,
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:signal",
        value_fn=lambda v: safe_int(v.signal_strength),
    ),
    SyncUpDriveSensorEntityDescription(
        key="last_updated",
        translation_key="last_updated",
        name="Last Updated",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:clock-outline",
        value_fn=lambda v: parse_iso_datetime(v.last_updated),
    ),
    SyncUpDriveSensorEntityDescription(
        key="address",
        translation_key="address",
        name="Last Location",
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:map-marker",
        value_fn=lambda v: (
            v.location.address
            if v.location is not None and v.location.address
            else None
        ),
        attrs_fn=_location_attrs,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SyncUpDriveConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up SyncUP DRIVE sensor entities from a config entry."""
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
            SyncUpDriveSensor(coordinator, vehicle_id, description)
            for vehicle_id in new_vehicle_ids
            for description in SENSOR_DESCRIPTIONS
        ]
        async_add_entities(entities)

    _async_add_new_vehicles()
    entry.async_on_unload(coordinator.async_add_listener(_async_add_new_vehicles))


class SyncUpDriveSensor(SyncUpDriveEntity, SensorEntity):
    """Sensor entity representing a single telemetry value for a vehicle."""

    entity_description: SyncUpDriveSensorEntityDescription

    def __init__(
        self,
        coordinator: SyncUpDriveCoordinator,
        vehicle_id: str,
        description: SyncUpDriveSensorEntityDescription,
    ) -> None:
        """Initialize the vehicle telemetry sensor."""
        super().__init__(coordinator, vehicle_id)
        self.entity_description = description
        self._attr_unique_id = f"{vehicle_id}_{description.key}"

    @property
    def native_value(self) -> StateType | datetime:
        """Return the current sensor value."""
        vehicle = self.vehicle
        if vehicle is None:
            return None
        return self.entity_description.value_fn(vehicle)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return optional extra state attributes for the sensor."""
        vehicle = self.vehicle
        if vehicle is None or self.entity_description.attrs_fn is None:
            return {}
        return self.entity_description.attrs_fn(vehicle)
