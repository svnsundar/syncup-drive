"""Tests for T-Life response mapping (tlife.py).

Payloads mirror the real ``fetch/dashboard`` / ``fetch/thingsById`` shapes from
the 12.6.1 capture, with synthetic (non-real) ids, VIN and coordinates.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time

import jwt as _pyjwt

from custom_components.syncup_drive.auth import AuthConfig, SyncUpDriveAuthManager
from custom_components.syncup_drive.const import AUTH_TLIFE_POP, TLIFE_DAT_BASE_URL
from custom_components.syncup_drive.pop import PopSigner
from custom_components.syncup_drive.tlife import (
    TLifeApiClient,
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


# --- live data-path assembly (profile bootstrap + dashboard PoP) ------------------


def _future_id_token() -> str:
    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'RS256'})}.{seg({'exp': int(time.time()) + 3600})}.sig"


def _decode_pop(token: str) -> dict:
    return _pyjwt.decode(token, options={"verify_signature": False})


def test_fetch_vehicles_bootstraps_participant_key_and_signs_dashboard(
    fake_session_cls, fake_response_cls
):
    """The poll fetches the profile participant-key, then signs + POSTs the dashboard
    with the capture-faithful header set and ehts (http-method;body, no uri)."""
    dashboard_json = {
        "data": {
            "syncupResponse": {
                "items": [
                    {
                        "thingId": "veh-1",
                        "thingType": "DRIVE",
                        "thingName": "Car",
                        "deviceId": "d1",
                        "latitude": 47.0,
                        "hasLatitude": True,
                        "longitude": -122.0,
                        "hasLongitude": True,
                    }
                ],
                "devices": [{"id": "d1", "status": "ACTIVE", "model": "SD-7000T1"}],
            }
        }
    }
    session = fake_session_cls(
        [
            # 1) profile bootstrap: participant-key comes back as a response header.
            fake_response_cls(status=200, json_data={}, headers={"x-kyobi-participantkey": "PK-abc"}),
            # 2) dashboard.
            fake_response_cls(status=200, json_data=dashboard_json),
        ]
    )

    persisted: dict = {}

    async def _persist(fields):
        persisted.update(fields)

    config = AuthConfig(
        mode=AUTH_TLIFE_POP,
        token=_future_id_token(),
        originator_token=_future_id_token(),
        pop_private_key_pem=PopSigner.generate().private_pem(),
        session_id="sess-123",
        dat_base_url=TLIFE_DAT_BASE_URL,
    )
    auth = SyncUpDriveAuthManager(config, on_auth_persist=_persist)
    client = TLifeApiClient(
        session, auth, base_url="https://t-life.t-mobile.com/",
        dashboard_endpoint="syncup/v3/auth/fetch/dashboard",
    )

    vehicles = asyncio.run(client.async_fetch_vehicles())

    # Two POSTs: profile bootstrap first, then dashboard.
    assert len(session.calls) == 2
    assert session.calls[0][1].endswith("/profile/v2/fetch/profile")
    assert session.calls[1][1].endswith("/syncup/v3/auth/fetch/dashboard")

    # Participant key was cached + persisted, and the device id generated + persisted.
    assert auth.participant_key == "PK-abc"
    assert persisted.get("participant_key") == "PK-abc"
    assert len(persisted.get("kyobi_device_id", "")) == 16

    # The dashboard carried the required session-scoped headers.
    dash_headers = session.calls[1][2]["headers"]
    assert dash_headers["x-kyobi-participantkey"] == "PK-abc"
    assert dash_headers["session-id"] == "sess-123"
    assert dash_headers["token-type-loa"] == "loa2"
    assert dash_headers["Syncup-Product"] == "DRIVE"
    assert len(dash_headers["x-kyobi-deviceid"]) == 16

    # The dashboard PoP signs http-method;body (no uri), matching the capture.
    dash_ehts = _decode_pop(dash_headers["x-authorization"])["ehts"].split(";")
    assert dash_ehts[-2:] == ["http-method", "body"]
    assert "uri" not in dash_ehts
    assert dash_ehts[0] == "Syncup-Product"

    # The profile PoP uses its own (different) ehts set, also body-trailered.
    prof_ehts = _decode_pop(session.calls[0][2]["headers"]["x-authorization"])["ehts"].split(";")
    assert prof_ehts[0] == "x-api-call"
    assert "x-kyobi-childsessionid" in prof_ehts
    assert "x-kyobi-participantkey" not in prof_ehts  # profile returns it; doesn't send it
    assert prof_ehts[-2:] == ["http-method", "body"]

    # Vehicle mapped.
    assert set(vehicles) == {"veh-1"}
    assert vehicles["veh-1"].is_online is True
