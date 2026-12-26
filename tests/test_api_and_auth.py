"""Tests for SyncUpDriveApiClient, SyncUpDriveAuthManager, and DemoVehicleClient."""

from __future__ import annotations

import asyncio
import time

import aiohttp
import pytest

from custom_components.syncup_drive.api import (
    DemoVehicleClient,
    SyncUpDriveApiClient,
    SyncUpDriveAuthError,
    SyncUpDriveConnectionError,
    SyncUpDriveMappingError,
)
from custom_components.syncup_drive.auth import AuthConfig, SyncUpDriveAuthManager
from custom_components.syncup_drive.const import (
    AUTH_BEARER,
    AUTH_NONE,
    AUTH_OAUTH2_REFRESH,
    DEFAULT_ENDPOINT_PROFILE,
)

SAMPLE_API_PAYLOAD = {
    "vehicles": [
        {
            "id": "api_v1",
            "name": "API SUV",
            "vin": "TEST1234567890",
            "fuel_level_pct": 64.0,
            "battery_voltage": 12.55,
            "odometer_miles": 18500.2,
            "location": {"latitude": 37.77, "longitude": -122.42},
        }
    ]
}


class TestAuthManager:
    def test_none_auth_returns_no_authorization_header(self, fake_session_cls) -> None:
        mgr = SyncUpDriveAuthManager(AuthConfig(mode=AUTH_NONE, extra_headers={"X-Test": "1"}))
        session = fake_session_cls([])
        assert asyncio.run(mgr.async_get_access_token(session)) is None
        headers = mgr.get_headers()
        assert "Authorization" not in headers
        assert headers["X-Test"] == "1"

    def test_bearer_auth_header_and_missing_token(self, fake_session_cls) -> None:
        mgr = SyncUpDriveAuthManager(AuthConfig(mode=AUTH_BEARER, token="secret-tok"))
        session = fake_session_cls([])
        assert asyncio.run(mgr.async_get_access_token(session)) == "secret-tok"
        assert mgr.get_headers()["Authorization"] == "Bearer secret-tok"

        # Already prefixed with Bearer should not double-prefix
        mgr2 = SyncUpDriveAuthManager(AuthConfig(mode=AUTH_BEARER, token="Bearer abc123"))
        assert mgr2.get_headers()["Authorization"] == "Bearer abc123"

        empty = SyncUpDriveAuthManager(AuthConfig(mode=AUTH_BEARER, token=""))
        with pytest.raises(SyncUpDriveAuthError):
            asyncio.run(empty.async_get_access_token(session))

    def test_oauth2_refresh_flow_and_callback(self, fake_response_cls, fake_session_cls) -> None:
        updated: list[tuple[str | None, str | None]] = []

        async def on_update(access: str | None, refresh: str | None) -> None:
            updated.append((access, refresh))

        mgr = SyncUpDriveAuthManager(
            AuthConfig(
                mode=AUTH_OAUTH2_REFRESH,
                token="old-tok",
                refresh_token="old-ref",
                client_id="cid",
                token_url="https://auth.example.invalid/token",
                expires_at=time.time() - 10,
            ),
            on_token_update=on_update,
        )
        assert mgr.is_expired is True
        session = fake_session_cls(
            [
                fake_response_cls(
                    status=200,
                    json_data={
                        "access_token": "new-tok",
                        "refresh_token": "new-ref",
                        "expires_in": 3600,
                    },
                )
            ]
        )
        token = asyncio.run(mgr.async_get_access_token(session))
        assert token == "new-tok"
        assert mgr.is_expired is False
        assert updated == [("new-tok", "new-ref")]
        assert mgr.get_headers()["Authorization"] == "Bearer new-tok"
        assert session.calls[0][0] == "POST"
        assert session.calls[0][1] == "https://auth.example.invalid/token"

    def test_oauth2_refresh_rejected_raises_auth_error(self, fake_response_cls, fake_session_cls) -> None:
        mgr = SyncUpDriveAuthManager(
            AuthConfig(
                mode=AUTH_OAUTH2_REFRESH,
                refresh_token="bad-ref",
                token_url="https://auth.example.invalid/token",
            )
        )
        session = fake_session_cls(
            [fake_response_cls(status=401, json_data={"error": "invalid_grant"})]
        )
        with pytest.raises(SyncUpDriveAuthError, match="invalid_grant"):
            asyncio.run(mgr.async_refresh_token(session))


class TestApiClient:
    def test_fetch_vehicles_bearer_success(self, fake_response_cls, fake_session_cls) -> None:
        session = fake_session_cls([fake_response_cls(status=200, json_data=SAMPLE_API_PAYLOAD)])
        auth = SyncUpDriveAuthManager(AuthConfig(mode=AUTH_BEARER, token="tok-xyz"))
        client = SyncUpDriveApiClient(
            session,
            base_url="https://api.example.invalid",
            vehicles_endpoint="/v1/vehicles",
            auth_manager=auth,
            headers={"X-Custom": "yes"},
            endpoint_profile=DEFAULT_ENDPOINT_PROFILE,
        )
        vehicles = asyncio.run(client.async_fetch_vehicles())
        assert "api_v1" in vehicles
        assert vehicles["api_v1"].fuel_level_pct == 64.0
        method, url, kwargs = session.calls[0]
        assert method == "GET"
        assert url == "https://api.example.invalid/v1/vehicles"
        assert kwargs["headers"]["Authorization"] == "Bearer tok-xyz"
        assert kwargs["headers"]["X-Custom"] == "yes"

    def test_401_triggers_single_oauth_refresh_retry(self, fake_response_cls, fake_session_cls) -> None:
        session = fake_session_cls(
            [
                fake_response_cls(status=401, json_data={"error": "expired"}),
                fake_response_cls(
                    status=200,
                    json_data={"access_token": "refreshed-tok", "expires_in": 3600},
                ),
                fake_response_cls(status=200, json_data=SAMPLE_API_PAYLOAD),
            ]
        )
        auth = SyncUpDriveAuthManager(
            AuthConfig(
                mode=AUTH_OAUTH2_REFRESH,
                token="stale-tok",
                refresh_token="ref-tok",
                token_url="https://auth.example.invalid/token",
                expires_at=time.time() + 3600,
            )
        )
        client = SyncUpDriveApiClient(
            session,
            base_url="https://api.example.invalid",
            vehicles_endpoint="/v1/vehicles",
            auth_manager=auth,
        )
        vehicles = asyncio.run(client.async_fetch_vehicles())
        assert "api_v1" in vehicles
        assert len(session.calls) == 3
        assert session.calls[2][2]["headers"]["Authorization"] == "Bearer refreshed-tok"

    def test_401_without_refresh_raises_auth_error(self, fake_response_cls, fake_session_cls) -> None:
        session = fake_session_cls([fake_response_cls(status=401, json_data={})])
        client = SyncUpDriveApiClient(
            session,
            base_url="https://api.example.invalid",
            vehicles_endpoint="/v1/vehicles",
        )
        with pytest.raises(SyncUpDriveAuthError):
            asyncio.run(client.async_fetch_vehicles())

    def test_timeout_and_network_errors(self, fake_session_cls) -> None:
        timeout_session = fake_session_cls([TimeoutError("slow")])
        client = SyncUpDriveApiClient(timeout_session, base_url="https://api.example.invalid")
        with pytest.raises(SyncUpDriveConnectionError, match="timed out"):
            asyncio.run(client.async_fetch_vehicles())

        net_session = fake_session_cls([aiohttp.ClientError("reset")])
        client2 = SyncUpDriveApiClient(net_session, base_url="https://api.example.invalid")
        with pytest.raises(SyncUpDriveConnectionError, match="network error"):
            asyncio.run(client2.async_fetch_vehicles())

    def test_bad_json_and_bad_mapping_raise_mapping_error(
        self, fake_response_cls, fake_session_cls
    ) -> None:
        bad_json_session = fake_session_cls([fake_response_cls(status=200, json_error=ValueError("bad"))])
        client = SyncUpDriveApiClient(bad_json_session, base_url="https://api.example.invalid")
        with pytest.raises(SyncUpDriveMappingError):
            asyncio.run(client.async_fetch_vehicles())

        wrong_shape_session = fake_session_cls([fake_response_cls(status=200, json_data={"wrong": []})])
        client2 = SyncUpDriveApiClient(wrong_shape_session, base_url="https://api.example.invalid")
        with pytest.raises(SyncUpDriveMappingError):
            asyncio.run(client2.async_fetch_vehicles())

    def test_blank_base_url_rejected(self, fake_session_cls) -> None:
        client = SyncUpDriveApiClient(fake_session_cls([]), base_url="")
        with pytest.raises(SyncUpDriveConnectionError, match="No base_url"):
            asyncio.run(client.async_fetch_vehicles())


class TestDemoVehicleClient:
    def test_demo_returns_two_valid_vehicles(self) -> None:
        client = DemoVehicleClient(simulate=True)
        snap1 = client.fetch_vehicles()
        snap2 = client.fetch_vehicles()
        assert len(snap1) == 2
        assert set(snap1.keys()) == {"demo_vehicle_1", "demo_vehicle_2"}

        for v in snap1.values():
            assert v.location is not None
            assert v.location.latitude is not None
            assert v.location.longitude is not None
            assert v.fuel_level_pct is not None
            assert v.battery_voltage is not None
            assert v.last_trip is not None

        # Simulation changes telemetry on subsequent polls
        assert snap1["demo_vehicle_1"].fuel_level_pct != snap2["demo_vehicle_1"].fuel_level_pct

        static_client = DemoVehicleClient(simulate=False)
        a = static_client.fetch_vehicles()
        b = static_client.fetch_vehicles()
        assert a["demo_vehicle_1"].fuel_level_pct == b["demo_vehicle_1"].fuel_level_pct
        assert a["demo_vehicle_1"].is_parked is True
