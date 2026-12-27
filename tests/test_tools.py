"""Tests for capture/discovery tools and cross-module compatibility with ha-core."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from custom_components.syncup_drive.api import parse_endpoint_profile
from tools import har_to_adapter, mint_id_token_probe, mitm_syncup_capture

REPO_ROOT = Path(__file__).resolve().parent.parent

SYNTHETIC_VEHICLE_RESPONSE = {
    "data": {
        "vehicles": [
            {
                "id": "veh-101",
                "displayName": "Family SUV",
                "vin": "1HGCM82633A004352",
                "make": "Honda",
                "model": "CR-V",
                "year": 2024,
                "device": {"id": "dev-42", "model": "SD-7000T1", "signalStrength": 88},
                "location": {
                    "lat": 37.774929,
                    "lon": -122.419416,
                    "accuracyMeters": 5.5,
                    "heading": 120.0,
                    "address": "123 Market St, San Francisco, CA",
                },
                "telemetry": {
                    "fuelLevelPercent": 67.5,
                    "batteryVoltage": 12.62,
                    "odometerMiles": 18420.3,
                    "speedMph": 0.0,
                },
                "status": {"ignitionOn": False, "isParked": True, "online": True},
                "diagnostics": {
                    "checkEngineLight": True,
                    "lowBattery": False,
                    "dtcs": [{"code": "P0420", "description": "Catalyst Efficiency"}],
                },
                "alerts": {"disturbance": False, "tow": False},
                "updatedAt": "2026-12-24T03:00:00Z",
            }
        ]
    },
    "access_token": "SECRET_BODY_TOKEN",
}


class TestMitmSyncupCapture:
    def test_host_matching_and_passive_filters(self) -> None:
        assert mitm_syncup_capture.matches_target_host("api.t-mobile.example", "/syncup/vehicles")
        assert mitm_syncup_capture.matches_target_host("munic-obd2.cloud.iot.t-mobile.com", "/tracks")
        assert mitm_syncup_capture.matches_target_host("demo.integration.cloudconnect.io", "/v3/messages")
        assert mitm_syncup_capture.matches_target_host("example.invalid", "/tlife/locate")
        assert not mitm_syncup_capture.matches_target_host("cdn.unrelated.example", "/logo.png")

    def test_redaction_strips_secrets_and_pii(self) -> None:
        rec = mitm_syncup_capture.build_capture_record(
            method="GET",
            url="https://api.example.invalid/v1/vehicles?access_token=URLSECRET&vin=1HGCM82633A004352",
            status_code=200,
            request_headers={
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456",
                "Cookie": "sid=cookie_secret",
                "X-Api-Key": "apikey_secret",
            },
            response_headers={"Set-Cookie": "auth=resp_cookie"},
            response_body=json.dumps(SYNTHETIC_VEHICLE_RESPONSE),
            redact_pii=True,
        )
        dumped = json.dumps(rec)
        for leak in (
            "URLSECRET",
            "eyJhbGci",
            "cookie_secret",
            "apikey_secret",
            "resp_cookie",
            "SECRET_BODY_TOKEN",
            "1HGCM82633A004352",
            "123 Market St",
            "37.774929",
        ):
            assert leak not in dumped, f"Leaked sensitive value: {leak}"

        assert rec["request_headers"]["Authorization"] == f"Bearer {mitm_syncup_capture.REDACTED}"
        assert rec["response_body"]["data"]["vehicles"][0]["location"]["lat"] == 37.77
        assert "batteryVoltage" in rec["vehicle_keys"]
        assert "odometerMiles" in rec["vehicle_keys"]

    def test_self_test_flag(self) -> None:
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools" / "mitm_syncup_capture.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "passed" in res.stdout.lower()


class TestHarToAdapterAndHaCoreCompat:
    def test_synthetic_har_and_jsonl_end_to_end_with_ha_core(self, tmp_path: Path) -> None:
        har_doc = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://static.example.invalid/bundle.js",
                            "headers": [],
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                            "content": {"text": "console.log('hi')"},
                        },
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.invalid/v1/syncup/vehicles?token=TOPSECRET",
                            "headers": [
                                {"name": "Authorization", "value": "Bearer supersecret"},
                                {"name": "Accept", "value": "application/json"},
                            ],
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "content": {"text": json.dumps(SYNTHETIC_VEHICLE_RESPONSE)},
                        },
                    },
                ]
            }
        }
        har_path = tmp_path / "capture.har"
        har_path.write_text(json.dumps(har_doc), encoding="utf-8")

        entries = har_to_adapter.load_capture(har_path)
        ranked = har_to_adapter.rank_endpoints(entries)
        assert ranked[0]["index"] == 1
        assert ranked[0]["score"] > 20

        profile = har_to_adapter.build_endpoint_profile(ranked[0]["entry"])
        assert "TOPSECRET" not in json.dumps(profile)
        assert "supersecret" not in json.dumps(profile)
        assert profile["auth_mode"] == "bearer"
        assert profile["items_path"] == "data.vehicles"

        # Cross-module verification: generated profile parses directly in ha-core!
        vehicles = parse_endpoint_profile(profile, SYNTHETIC_VEHICLE_RESPONSE)
        assert len(vehicles) == 1
        v = vehicles[0]
        assert v.vehicle_id == "veh-101"
        assert v.battery_voltage == 12.62
        assert v.fuel_level_pct == 67.5
        assert v.odometer_miles == 18420.3
        assert v.location is not None and v.location.latitude == 37.774929
        assert v.check_engine_on is True
        assert [d.code for d in v.dtcs] == ["P0420"]

        # JSONL capture input works identically
        jsonl_record = mitm_syncup_capture.build_capture_record(
            method="GET",
            url="https://api.example.invalid/v1/syncup/vehicles",
            status_code=200,
            request_headers={"Authorization": "Bearer abc"},
            response_headers={"Content-Type": "application/json"},
            response_body=json.dumps(SYNTHETIC_VEHICLE_RESPONSE),
            redact_pii=True,
        )
        jsonl_path = tmp_path / "capture.jsonl"
        jsonl_path.write_text(json.dumps(jsonl_record) + "\n", encoding="utf-8")
        jsonl_entries = har_to_adapter.load_capture(jsonl_path)
        assert len(jsonl_entries) == 1
        jsonl_profile = har_to_adapter.build_endpoint_profile(jsonl_entries[0])
        assert jsonl_profile["items_path"] == "data.vehicles"

    def test_self_test_flag(self) -> None:
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools" / "har_to_adapter.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "passed" in res.stdout.lower()

    def test_sample_profile_parses_in_ha_core(self) -> None:
        sample_profile_path = REPO_ROOT / "tools" / "sample_endpoint_profile.json"
        profile = json.loads(sample_profile_path.read_text(encoding="utf-8"))
        assert "example.invalid" in profile["base_url"]
        ha_vehicles = parse_endpoint_profile(profile, SYNTHETIC_VEHICLE_RESPONSE)
        assert len(ha_vehicles) == 1
        assert ha_vehicles[0].vehicle_id == "veh-101"


class TestMintIdTokenProbe:
    """The isolated ras/v3/token id_token mint probe (tools/mint_id_token_probe.py)."""

    def test_self_test_in_process(self) -> None:
        assert mint_id_token_probe.main(["--self-test"]) == 0

    def test_self_test_flag_standalone(self) -> None:
        # Runs the script in a fresh interpreter: proves it loads the integration's
        # leaf modules without the Home Assistant stack installed.
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools" / "mint_id_token_probe.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "self-test OK" in res.stdout

    def test_find_device_material_digs_out_fields(self) -> None:
        doc = {
            "data": {
                "entries": [
                    {"domain": "other", "data": {"nope": 1}},
                    {
                        "data": {
                            "pop_private_key": "RSA",
                            "dh_private_key": "DH",
                            "dat": "DAT",
                            "dat_device_id": "DEV",
                            "user_id": "U-7",
                            "sso_session_id": "SSO",
                            "token": "ignored",
                        }
                    },
                ]
            }
        }
        found = mint_id_token_probe.find_device_material(doc)
        assert found["dat"] == "DAT"
        assert found["user_id"] == "U-7"
        assert "token" not in found

    def test_redact_never_leaks_secret(self) -> None:
        red = mint_id_token_probe._redact("topsecrettoken")
        assert "topsecrettoken" not in red
        assert "fp:" in red and "len=14" in red
        assert "secret" not in mint_id_token_probe._redact("topsecrettoken", keep=0)
        assert mint_id_token_probe._redact(None) == "(none)"

    async def test_mint_from_material_against_fake_server(
        self, fake_session_cls, fake_response_cls
    ) -> None:
        import base64

        def _jwt(exp: int) -> str:
            def seg(obj: dict) -> str:
                return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

            return f"{seg({'alg': 'RS256'})}.{seg({'exp': exp})}.sig"

        minted = _jwt(4102444800)
        session = fake_session_cls(
            [
                fake_response_cls(
                    status=200,
                    json_data={
                        "id_tokens": [{"id_token.direct": minted}],
                        "sso_session_id": "SSO-ROLLED",
                    },
                )
            ]
        )
        keys = mint_id_token_probe.DeviceKeyMaterial.generate()
        rsa_pem, dh_pem = keys.to_pems()
        material = {
            "pop_private_key": rsa_pem,
            "dh_private_key": dh_pem,
            "dat": "FAKE_DAT",
            "dat_device_id": "DEV",
            "user_id": "U-9",
            "sso_session_id": "SSO-9",
        }

        result = await mint_id_token_probe.mint_from_material(
            session, material, base_url="https://example.invalid/"
        )
        assert result["ok"] is True
        assert result["id_token"] == minted
        assert result["sso_session_id"] == "SSO-ROLLED"
        assert result["sso_rolled"] is True
        assert result["id_token_ttl_seconds"] > 0
        method, url, kwargs = session.calls[0]
        assert method == "POST"
        assert url.endswith("/ras/v3/token")
        assert kwargs["headers"].get("x-authorization")
