"""Tests for T-Life response mapping (tlife.py).

Payloads mirror the real ``fetch/dashboard`` / ``fetch/thingsById`` shapes from
the 12.6.1 capture, with synthetic (non-real) ids, VIN and coordinates.
"""

from __future__ import annotations

from custom_components.syncup_drive.tlife import (
    epoch_ms_to_iso,
    map_dashboard,
    map_thing,
    map_thing_by_id,
)

_THING = {
    "thingId": "thing-1",
    "thingName": "Family Car",
    "thingType": "DRIVE",
    "deviceId": "dev-1",
    "latitude": 47.5,
    "hasLatitude": True,
    "longitude": -122.3,
    "hasLongitude": True,
    "batteryLevel": 12142,
    "hasBatteryLevel": True,
    "lastUpdatedAt": "1798244551681",
    "hasLastUpdatedAt": True,
    "vehicleStatus": "PARKED",
    "hasVehicleStatus": True,
    "fuelLevelStatus": "FULL",
    "hasFuelLevelStatus": True,
    "batteryStatus": "HEALTHY",
    "hasBatteryStatus": True,
    "engineHealthStatus": "NO_PROBLEMS",
    "hasEngineHealthStatus": True,
    "fuelLevelPercent": 70.0,
    "vehicleYear": 2015,
    "vehicleMake": "Subaru",
    "vehicleModel": "Legacy",
    "vin": "TESTVIN0000000001",
    "odometerReading": 153740,
}

_DEVICE = {"id": "dev-1", "model": "SD 7000T", "wifiStatus": "ONLINE", "status": "ACTIVE"}


def _dashboard(items, devices):
    return {
        "status": "OK",
        "code": 200,
        "data": {"syncupResponse": {"items": items, "devices": devices}},
    }


def test_map_thing_full():
    vs = map_thing(_THING, device=_DEVICE)
    assert vs is not None
    assert vs.vehicle_id == "thing-1"
    assert vs.name == "Family Car"
    assert vs.make == "Subaru" and vs.model == "Legacy" and vs.year == 2015
    assert vs.vin == "TESTVIN0000000001"
    assert vs.device_model == "SD 7000T"
    assert vs.fuel_level_pct == 70.0
    assert vs.odometer_miles == 153740.0
    assert vs.battery_voltage == 12.142  # millivolts -> volts
    assert vs.is_parked is True
    assert vs.ignition_on is False
    assert vs.is_online is True
    assert vs.check_engine_on is False
    assert vs.low_battery is False
    assert vs.location is not None
    assert vs.location.latitude == 47.5 and vs.location.longitude == -122.3
    assert vs.last_updated == "2026-12-26T00:22:31.681000+00:00"


def test_status_vocabulary_mapping():
    driving = map_thing({**_THING, "vehicleStatus": "DRIVING"})
    assert driving.ignition_on is True and driving.is_parked is False

    problem = map_thing({**_THING, "engineHealthStatus": "PROBLEMS_FOUND"})
    assert problem.check_engine_on is True

    low = map_thing({**_THING, "batteryStatus": "LOW"})
    assert low.low_battery is True


def test_has_flag_gates_stale_values():
    # Present value but flag False -> ignored.
    vs = map_thing({**_THING, "latitude": 1.0, "hasLatitude": False, "longitude": 1.0, "hasLongitude": False})
    assert vs.location is None


def test_non_drive_thing_is_skipped():
    assert map_thing({**_THING, "thingType": "TRACKER"}) is None


def test_thing_without_id_is_skipped():
    assert map_thing({"thingType": "DRIVE"}) is None


def test_battery_level_below_threshold_is_not_voltage():
    vs = map_thing({**_THING, "batteryLevel": 80, "hasBatteryLevel": True})
    assert vs.battery_voltage is None


def test_map_dashboard_joins_device_and_filters():
    payload = _dashboard(
        [_THING, {"thingId": "t2", "thingType": "TRACKER"}],
        [_DEVICE],
    )
    vehicles = map_dashboard(payload)
    assert set(vehicles) == {"thing-1"}
    assert vehicles["thing-1"].device_model == "SD 7000T"
    assert vehicles["thing-1"].is_online is True


def test_map_dashboard_empty_or_malformed():
    assert map_dashboard({}) == {}
    assert map_dashboard({"data": {"syncupResponse": {}}}) == {}
    assert map_dashboard({"data": "nope"}) == {}


def test_map_thing_by_id():
    vs = map_thing_by_id({"status": "OK", "data": _THING})
    assert vs is not None and vs.vehicle_id == "thing-1" and vs.make == "Subaru"
    assert map_thing_by_id({"status": "OK"}) is None


def test_epoch_ms_to_iso():
    assert epoch_ms_to_iso("1798244551681") == "2026-12-26T00:22:31.681000+00:00"
    assert epoch_ms_to_iso(0) is None
    assert epoch_ms_to_iso("notanumber") is None
