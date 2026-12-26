"""Tests for DeviceTracker, Sensor, and BinarySensor entity platforms."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from homeassistant.components.device_tracker import SourceType
from homeassistant.config_entries import ConfigEntry

from custom_components.syncup_drive import binary_sensor, device_tracker, sensor
from custom_components.syncup_drive.const import DOMAIN, MODE_TLIFE_API
from custom_components.syncup_drive.coordinator import SyncUpDriveCoordinator
from custom_components.syncup_drive.entity import parse_iso_datetime, safe_float, safe_int
from custom_components.syncup_drive.models import (
    TripSummary,
    VehicleDTC,
    VehicleLocation,
    VehicleState,
)


def _setup_coord(hass, initial: dict[str, VehicleState]):
    entry = ConfigEntry(entry_id="ent_1", domain=DOMAIN, data={"mode": MODE_TLIFE_API})
    coord = SyncUpDriveCoordinator(hass, entry, mode=MODE_TLIFE_API)
    coord.data = dict(initial)
    entry.runtime_data = coord
    return entry, coord


def _full_vehicle() -> VehicleState:
    return VehicleState(
        vehicle_id="veh_full",
        name="Family SUV",
        vin="VIN12345",
        make="Toyota",
        model="Highlander",
        year=2023,
        device_id="sd7000-01",
        device_model="SD-7000T1",
        location=VehicleLocation(
            latitude=37.7749,
            longitude=-122.4194,
            accuracy=8.5,
            speed_mph=35.0,
            heading=90.0,
            address="100 Main St",
            timestamp="2026-12-23T18:00:00Z",
        ),
        fuel_level_pct=72.5,
        battery_voltage=12.64,
        odometer_miles=24318.4,
        speed_mph=None,  # Tests fallback to location.speed_mph
        ignition_on=True,
        is_parked=False,
        is_online=True,
        check_engine_on=True,
        low_battery=False,
        disturbance_alert=False,
        tow_alert=True,
        dtcs=[
            VehicleDTC(code="P0420", description="Catalyst low", severity="warning"),
            VehicleDTC(code="P0300", description="Random misfire", severity="critical"),
        ],
        last_trip=TripSummary(
            trip_id="trip_1",
            distance_miles=12.4,
            duration_seconds=1680,
            max_speed_mph=58.2,
            avg_mpg=26.4,
            started_at="2026-12-23T17:15:00+00:00",
            ended_at="2026-12-23T17:43:00+00:00",
        ),
        signal_strength=85,
        last_updated="2026-12-23T18:05:00Z",
        raw_data={"firmware_version": "1.2.3"},
    )


class TestEntityHelpers:
    def test_safe_float_int_reject_nan_inf_bool(self) -> None:
        assert safe_float(float("nan")) is None
        assert safe_float(float("inf")) is None
        assert safe_float(True) is None
        assert safe_int(float("nan")) is None
        assert safe_int(float("inf")) is None
        assert safe_int(False) is None
        assert safe_int("42.6") == 43

    def test_parse_iso_datetime(self) -> None:
        dt = parse_iso_datetime("2026-12-23T18:05:00Z")
        assert isinstance(dt, datetime)
        assert dt.tzinfo is not None
        naive = parse_iso_datetime("2026-12-23T18:05:00")
        assert naive is not None and naive.tzinfo == UTC
        assert parse_iso_datetime("not-a-date") is None
        assert parse_iso_datetime("") is None
        assert parse_iso_datetime(None) is None


class TestEntityPlatforms:
    def test_device_tracker_values_and_dynamic_discovery(self, hass) -> None:
        entry, coord = _setup_coord(hass, {"veh_full": _full_vehicle()})
        added: list = []
        asyncio.run(device_tracker.async_setup_entry(hass, entry, added.extend))
        assert len(added) == 1

        tracker = added[0]
        assert tracker.source_type == SourceType.GPS
        assert tracker.latitude == 37.7749
        assert tracker.longitude == -122.4194
        assert tracker.location_accuracy == 8.5
        assert tracker.icon == "mdi:car-connected"
        assert tracker.available is True
        attrs = tracker.extra_state_attributes
        assert attrs["speed_mph"] == 35.0  # fallback from location
        assert attrs["address"] == "100 Main St"
        assert attrs["vin"] == "VIN12345"

        info = tracker.device_info
        assert info["identifiers"] == {(DOMAIN, "veh_full")}
        assert info["manufacturer"] == "Toyota"
        assert info["model"] == "2023 Highlander"
        assert info["sw_version"] == "1.2.3"
        assert info["hw_version"] == "SD-7000T1"
        assert info["serial_number"] == "sd7000-01"

        # Dynamically add second vehicle with empty/partial telemetry
        coord.async_set_updated_data(
            {
                "veh_full": _full_vehicle(),
                "veh_empty": VehicleState(vehicle_id="veh_empty", name="Bare Car"),
            }
        )
        assert len(added) == 2
        bare = added[1]
        assert bare.latitude is None
        assert bare.longitude is None
        assert bare.location_accuracy == 0.0
        assert bare.icon == "mdi:car"
        assert bare.device_info["manufacturer"] == "T-Mobile SyncUP"

    def test_sensor_values_dtcs_timestamps_and_device_info_consistency(self, hass) -> None:
        entry, coord = _setup_coord(hass, {"veh_full": _full_vehicle()})
        added: list = []
        asyncio.run(sensor.async_setup_entry(hass, entry, added.extend))
        assert len(added) == len(sensor.SENSOR_DESCRIPTIONS) == 12

        by_key = {e.entity_description.key: e for e in added}
        assert by_key["fuel_level"].native_value == 72.5
        assert by_key["battery_voltage"].native_value == 12.64
        assert by_key["odometer"].native_value == 24318.4
        assert by_key["speed"].native_value == 35.0
        assert by_key["dtc_count"].native_value == 2
        assert by_key["dtc_count"].extra_state_attributes["codes"] == ["P0420", "P0300"]
        assert len(by_key["dtc_count"].extra_state_attributes["dtcs"]) == 2
        assert by_key["last_trip_distance"].native_value == 12.4
        assert by_key["last_trip_duration"].native_value == 1680
        assert by_key["last_trip_max_speed"].native_value == 58.2
        assert by_key["last_trip_avg_mpg"].native_value == 26.4
        assert by_key["signal_strength"].native_value == 85
        assert isinstance(by_key["last_updated"].native_value, datetime)
        assert by_key["address"].native_value == "100 Main St"
        assert by_key["address"].extra_state_attributes["latitude"] == 37.7749

        # All entities share identical device identifiers
        assert {e.device_info["identifiers"].pop() for e in added} == {(DOMAIN, "veh_full")}

        # Dynamic add of bare vehicle: None-safe values everywhere
        coord.async_set_updated_data(
            {
                "veh_full": _full_vehicle(),
                "veh_bare": VehicleState(vehicle_id="veh_bare", name="Bare"),
            }
        )
        assert len(added) == 24
        bare_by_key = {e.entity_description.key: e for e in added[12:]}
        assert bare_by_key["fuel_level"].native_value is None
        assert bare_by_key["dtc_count"].native_value == 0
        assert bare_by_key["last_trip_distance"].native_value is None
        assert bare_by_key["last_updated"].native_value is None
        assert bare_by_key["address"].native_value is None

    def test_binary_sensor_values_and_dynamic_discovery(self, hass) -> None:
        entry, coord = _setup_coord(hass, {"veh_full": _full_vehicle()})
        added: list = []
        asyncio.run(binary_sensor.async_setup_entry(hass, entry, added.extend))
        assert len(added) == len(binary_sensor.BINARY_SENSOR_DESCRIPTIONS) == 7

        by_key = {e.entity_description.key: e for e in added}
        assert by_key["ignition"].is_on is True
        assert by_key["parked"].is_on is False
        assert by_key["online"].is_on is True
        assert by_key["check_engine"].is_on is True
        assert by_key["check_engine"].extra_state_attributes == {
            "dtc_count": 2,
            "codes": ["P0420", "P0300"],
        }
        assert by_key["low_battery"].is_on is False
        assert by_key["disturbance_alert"].is_on is False
        assert by_key["tow_alert"].is_on is True

        # Missing vehicle becomes unavailable & returns None
        coord.async_set_updated_data({})
        assert by_key["ignition"].available is False
        assert by_key["ignition"].is_on is None

        # New vehicle triggers dynamic addition with None-safe states
        coord.async_set_updated_data(
            {"veh_new": VehicleState(vehicle_id="veh_new", name="New")}
        )
        assert len(added) == 14
        assert added[7].is_on is None
