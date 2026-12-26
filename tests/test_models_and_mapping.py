"""Tests for data models, payload normalization, safe JSON-path extraction, and endpoint profiles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from custom_components.syncup_drive.api import (
    SyncUpDriveMappingError,
    extract_json_path,
    load_endpoint_profile_from_file,
    parse_endpoint_profile,
)
from custom_components.syncup_drive.const import DEFAULT_ENDPOINT_PROFILE
from custom_components.syncup_drive.models import (
    TripSummary,
    VehicleDTC,
    VehicleLocation,
    VehicleState,
    merge_vehicle_state,
    normalize_vehicle_payload,
    safe_bool,
    safe_float,
    safe_int,
    safe_str,
)


class TestExtractJsonPath:
    def test_nested_dicts_and_lists(self) -> None:
        payload = {
            "data": {
                "vehicles": [
                    {
                        "id": "v1",
                        "location": {"lat": 37.7749, "lon": -122.4194},
                        "meta-info": {"lastUpdated": "2026-12-23T12:00:00Z"},
                    }
                ]
            }
        }
        assert extract_json_path(payload, "data.vehicles[0].id") == "v1"
        assert extract_json_path(payload, "$.data.vehicles[0].location.lat") == 37.7749
        assert extract_json_path(payload, "data.vehicles.0.location.lon") == -122.4194
        assert extract_json_path(payload, "data.vehicles[0]['meta-info'].lastUpdated") == "2026-12-23T12:00:00Z"
        assert extract_json_path(payload, 'data.vehicles[0]["meta-info"]["lastUpdated"]') == "2026-12-23T12:00:00Z"

    def test_missing_paths_and_out_of_bounds(self) -> None:
        payload = {"vehicles": [{"id": "v1"}]}
        assert extract_json_path(payload, "vehicles[5].id") is None
        assert extract_json_path(payload, "vehicles[0].missing.deep", default="fallback") == "fallback"
        assert extract_json_path(payload, "", default="d") == "d"
        assert extract_json_path(payload, None, default="d") == "d"
        assert extract_json_path(payload, "vehicles.not_an_index") is None
        assert extract_json_path(payload, ["nonexistent", "vehicles[0].id"]) == "v1"

    def test_no_eval_injection_safety(self) -> None:
        payload = {"a": 1}
        sentinel = "__import__('os').system('echo PWNED')"
        assert extract_json_path(payload, sentinel) is None
        assert extract_json_path(payload, "a.__class__.__bases__[0]") is None


class TestCoercions:
    def test_safe_float(self) -> None:
        assert safe_float(12.5) == 12.5
        assert safe_float("42.1") == 42.1
        assert safe_float(0) == 0.0
        assert safe_float(True) is None
        assert safe_float(False) is None
        assert safe_float("") is None
        assert safe_float("abc") is None
        assert safe_float(None) is None

    def test_safe_int(self) -> None:
        assert safe_int(5) == 5
        assert safe_int(5.6) == 6
        assert safe_int("123") == 123
        assert safe_int("12.9") == 12
        assert safe_int(True) is None
        assert safe_int(None) is None
        assert safe_int("bad") is None

    def test_safe_bool(self) -> None:
        assert safe_bool(True) is True
        assert safe_bool(False) is False
        assert safe_bool(1) is True
        assert safe_bool(0) is False
        for truthy in ("true", "YES", "on", "active", "enabled", "1"):
            assert safe_bool(truthy) is True
        for falsy in ("false", "NO", "off", "inactive", "disabled", "0"):
            assert safe_bool(falsy) is False
        assert safe_bool("maybe") is None
        assert safe_bool(None) is None

    def test_safe_str(self) -> None:
        assert safe_str("  hello ") == "hello"
        assert safe_str("") is None
        assert safe_str("   ") is None
        assert safe_str(None) is None
        assert safe_str({"a": 1}) is None
        assert safe_str([1, 2]) is None


class TestVehicleStateModel:
    def test_defaults_and_roundtrip_serialization(self) -> None:
        minimal = VehicleState(vehicle_id="v1", name="Test Car")
        assert minimal.vin is None
        assert minimal.location is None
        assert minimal.dtcs == []
        assert minimal.last_trip is None
        assert minimal.raw_data == {}

        full = VehicleState(
            vehicle_id="v2",
            name="Roadster",
            vin="1HGCM82633A004352",
            make="Honda",
            model="Accord",
            year=2024,
            device_id="dev-1",
            device_model="SD-7000T1",
            location=VehicleLocation(
                latitude=37.77,
                longitude=-122.41,
                accuracy=5.0,
                speed_mph=0.0,
                heading=90.0,
                address="1 Market St",
                timestamp="2026-12-23T18:00:00+00:00",
            ),
            fuel_level_pct=65.5,
            battery_voltage=12.6,
            odometer_miles=10234.5,
            speed_mph=0.0,
            ignition_on=False,
            is_parked=True,
            is_online=True,
            check_engine_on=False,
            low_battery=False,
            disturbance_alert=False,
            tow_alert=False,
            dtcs=[VehicleDTC(code="P0420", description="Cat eff", severity="warning")],
            last_trip=TripSummary(
                trip_id="t1",
                distance_miles=14.2,
                duration_seconds=1200,
                max_speed_mph=62.5,
                avg_mpg=31.0,
                started_at="2026-12-23T17:00:00+00:00",
                ended_at="2026-12-23T17:20:00+00:00",
            ),
            signal_strength=80,
            last_updated="2026-12-23T18:01:00+00:00",
            raw_data={"source": "unit"},
        )
        as_dict = full.to_dict()
        # Ensure JSON serializable
        encoded = json.dumps(as_dict)
        restored = VehicleState.from_dict(json.loads(encoded))
        assert restored.vehicle_id == "v2"
        assert restored.name == "Roadster"
        assert restored.location is not None
        assert restored.location.latitude == 37.77
        assert restored.location.speed_mph == 0.0
        assert restored.dtcs[0].code == "P0420"
        assert restored.last_trip is not None
        assert restored.last_trip.distance_miles == 14.2

    def test_zero_values_preserved_in_normalization(self) -> None:
        state = normalize_vehicle_payload(
            {
                "vehicle_id": "v0",
                "speed_mph": 0,
                "fuel": 0,
                "latitude": 0.0,
                "longitude": 0.0,
                "dtc": "P0300, P0171",
            }
        )
        assert state.speed_mph == 0.0
        assert state.fuel_level_pct == 0.0
        assert state.location is not None
        assert state.location.latitude == 0.0
        assert state.location.longitude == 0.0
        assert [d.code for d in state.dtcs] == ["P0300", "P0171"]

    def test_merge_vehicle_state_preserves_existing_fields(self) -> None:
        base = normalize_vehicle_payload(
            {
                "vehicle_id": "v1",
                "name": "Family SUV",
                "vin": "TESTVIN123",
                "lat": 37.77,
                "lon": -122.41,
                "address": "123 Main St",
                "fuel": 70.0,
                "battery": 12.7,
                "odometer": 5000.0,
                "dtcs": [{"code": "P0420", "description": "Catalyst"}],
            }
        )
        patch = normalize_vehicle_payload({"vehicle_id": "v1", "battery": 11.9, "low_battery": True})
        merged = merge_vehicle_state(base, patch)
        assert merged.name == "Family SUV"
        assert merged.vin == "TESTVIN123"
        assert merged.fuel_level_pct == 70.0
        assert merged.odometer_miles == 5000.0
        assert merged.battery_voltage == 11.9
        assert merged.low_battery is True
        assert merged.location is not None
        assert merged.location.latitude == 37.77
        assert merged.location.address == "123 Main St"
        assert len(merged.dtcs) == 1

    def test_normalize_requires_identifier(self) -> None:
        with pytest.raises(ValueError):
            normalize_vehicle_payload({"fuel": 50})


class TestEndpointProfileParsing:
    def test_default_nested_profile(self) -> None:
        raw = {
            "vehicles": [
                {
                    "id": "veh-1",
                    "name": "My Car",
                    "vin": "VIN123",
                    "make": "Toyota",
                    "model": "RAV4",
                    "year": 2024,
                    "location": {
                        "latitude": 47.6062,
                        "longitude": -122.3321,
                        "accuracy": 6.5,
                        "speed_mph": 0.0,
                        "heading": 180.0,
                        "address": "Seattle, WA",
                        "timestamp": "2026-12-23T19:00:00Z",
                    },
                    "fuel_level_pct": 81.2,
                    "battery_voltage": 12.8,
                    "odometer_miles": 12345.6,
                    "ignition_on": False,
                    "is_parked": True,
                    "is_online": True,
                    "dtcs": [{"code": "P0101", "description": "MAF sensor", "severity": "warning"}],
                    "last_trip": {
                        "trip_id": "tr-1",
                        "distance_miles": 5.5,
                        "duration_seconds": 600,
                        "max_speed_mph": 45.0,
                        "avg_mpg": 29.5,
                    },
                    "signal_strength": 90,
                    "last_updated": "2026-12-23T19:01:00Z",
                }
            ]
        }
        vehicles = parse_endpoint_profile(DEFAULT_ENDPOINT_PROFILE, raw)
        assert len(vehicles) == 1
        v = vehicles[0]
        assert v.vehicle_id == "veh-1"
        assert v.location is not None and v.location.latitude == 47.6062
        assert v.dtcs[0].code == "P0101"
        assert v.last_trip is not None and v.last_trip.trip_id == "tr-1"

    def test_flat_items_path_and_field_map_profile(self) -> None:
        profile = {
            "items_path": "data.items",
            "field_map": {
                "vehicle_id": "uuid",
                "latitude": "gps.lat",
                "longitude": "gps.lng",
                "fuel_level_pct": "stats.fuel",
                "battery_voltage": "stats.voltage",
                "odometer_miles": "stats.odo",
                "ignition_on": "state.ign",
                "dtcs": "diag.codes",
            },
        }
        raw = {
            "data": {
                "items": [
                    {
                        "uuid": "flat-1",
                        "gps": {"lat": 34.05, "lng": -118.24},
                        "stats": {"fuel": "55.5", "voltage": "12.4", "odo": 25000},
                        "state": {"ign": "true"},
                        "diag": {"codes": ["P0420"]},
                    }
                ]
            }
        }
        vehicles = parse_endpoint_profile(profile, raw)
        assert len(vehicles) == 1
        v = vehicles[0]
        assert v.vehicle_id == "flat-1"
        assert v.location is not None and v.location.longitude == -118.24
        assert v.fuel_level_pct == 55.5
        assert v.battery_voltage == 12.4
        assert v.ignition_on is True
        assert [d.code for d in v.dtcs] == ["P0420"]

    def test_parse_errors(self) -> None:
        with pytest.raises(SyncUpDriveMappingError):
            parse_endpoint_profile({"vehicles_path": "missing"}, {"other": []})
        with pytest.raises(SyncUpDriveMappingError):
            parse_endpoint_profile({"vehicles_path": "v"}, {"v": "not-a-list"})
        with pytest.raises(SyncUpDriveMappingError):
            parse_endpoint_profile({"vehicles_path": "v", "fields": {}}, {"v": [{"foo": "bar"}]})

    def test_load_endpoint_profile_from_file(self, tmp_path: Path) -> None:
        good = tmp_path / "profile.json"
        good.write_text(json.dumps({"vehicles_path": "vehicles", "fields": {}}), encoding="utf-8")
        assert load_endpoint_profile_from_file(str(good))["vehicles_path"] == "vehicles"

        bad = tmp_path / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with pytest.raises(SyncUpDriveMappingError):
            load_endpoint_profile_from_file(str(bad))

        with pytest.raises(SyncUpDriveMappingError):
            load_endpoint_profile_from_file(str(tmp_path / "missing.json"))
