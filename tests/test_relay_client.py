"""Tests for the app-host relay consumer (relay_client.py).

The relay itself is a scratchpad service; here we exercise HA's consumer side with a
fake aiohttp session: the token/dashboard fetch helpers, their status mapping, and the
``data`` / ``token`` / ``auto`` strategies of :class:`TLifeRelayClient`.
"""

from __future__ import annotations

import asyncio

import jwt as _pyjwt

from custom_components.syncup_drive.api import (
    SyncUpDriveAuthError,
    SyncUpDriveConnectionError,
)
from custom_components.syncup_drive.const import (
    RELAY_STRATEGY_AUTO,
    RELAY_STRATEGY_DATA,
    RELAY_STRATEGY_TOKEN,
)
from custom_components.syncup_drive.pop import PopSigner
from custom_components.syncup_drive.relay_client import (
    RelayTokens,
    TLifeRelayClient,
    async_fetch_relay_dashboard,
    async_fetch_relay_tokens,
    async_relay_reachable,
)

RELAY = "http://127.0.0.1:8787"

_DASHBOARD = {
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

_TOKENS_BODY = {
    "swk_id_token": "eyJ.swk.token",
    "session_id": "sess-1",
    "participant_key": "PK-1",
    "kyobi_device_id": "abcdef0123456789",
    "user_id": "U-1",
    "captured_at": 1735430000.0,
}


def _decode_pop(token: str) -> dict:
    return _pyjwt.decode(token, options={"verify_signature": False})


# --- fetch helpers ----------------------------------------------------------------


def test_fetch_relay_tokens_success(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data=_TOKENS_BODY)])
    tokens = asyncio.run(async_fetch_relay_tokens(session, RELAY))
    assert isinstance(tokens, RelayTokens)
    assert tokens.swk_id_token == "eyJ.swk.token"
    assert tokens.session_id == "sess-1"
    assert tokens.participant_key == "PK-1"
    assert tokens.kyobi_device_id == "abcdef0123456789"
    assert tokens.captured_at == 1735430000.0
    # The GET hit /tokens on the configured relay.
    assert session.calls[0][0] == "GET"
    assert session.calls[0][1] == "http://127.0.0.1:8787/tokens"


def test_fetch_relay_tokens_no_token_yet_is_connection_error(
    fake_session_cls, fake_response_cls
):
    session = fake_session_cls([fake_response_cls(status=404, json_data={"error": "none"})])
    try:
        asyncio.run(async_fetch_relay_tokens(session, RELAY))
        raise AssertionError("expected SyncUpDriveConnectionError")
    except SyncUpDriveConnectionError as err:
        assert "donor phone" in str(err)


def test_fetch_relay_tokens_rejects_bad_secret(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=403, json_data={})])
    try:
        asyncio.run(async_fetch_relay_tokens(session, RELAY, auth_token="nope"))
        raise AssertionError("expected SyncUpDriveAuthError")
    except SyncUpDriveAuthError:
        pass
    # The shared secret was sent as x-relay-token.
    assert session.calls[0][2]["headers"]["x-relay-token"] == "nope"


def test_fetch_relay_tokens_missing_field(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data={"session_id": "s"})])
    try:
        asyncio.run(async_fetch_relay_tokens(session, RELAY))
        raise AssertionError("expected SyncUpDriveConnectionError")
    except SyncUpDriveConnectionError as err:
        assert "swk_id_token" in str(err)


def test_fetch_relay_dashboard_success_and_empty(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data=_DASHBOARD)])
    assert asyncio.run(async_fetch_relay_dashboard(session, RELAY)) == _DASHBOARD

    empty = fake_session_cls([fake_response_cls(status=404, json_data={})])
    assert asyncio.run(async_fetch_relay_dashboard(empty, RELAY)) is None


def test_relay_reachable(fake_session_cls, fake_response_cls):
    up = fake_session_cls([fake_response_cls(status=200, json_data={"status": "ok"})])
    assert asyncio.run(async_relay_reachable(up, RELAY)) is True

    forbidden = fake_session_cls([fake_response_cls(status=403, json_data={})])
    try:
        asyncio.run(async_relay_reachable(forbidden, RELAY, auth_token="x"))
        raise AssertionError("expected SyncUpDriveAuthError")
    except SyncUpDriveAuthError:
        pass


# --- TLifeRelayClient strategies --------------------------------------------------


def test_data_strategy_maps_cached_dashboard(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data=_DASHBOARD)])
    client = TLifeRelayClient(session, relay_url=RELAY, strategy=RELAY_STRATEGY_DATA)
    vehicles = asyncio.run(client.async_fetch_vehicles())
    assert set(vehicles) == {"veh-1"}
    assert vehicles["veh-1"].is_online is True
    # Exactly one call: GET /vehicles. No API/token traffic.
    assert len(session.calls) == 1
    assert session.calls[0][1].endswith("/vehicles")


def test_data_strategy_errors_when_cache_empty(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=404, json_data={})])
    client = TLifeRelayClient(session, relay_url=RELAY, strategy=RELAY_STRATEGY_DATA)
    try:
        asyncio.run(client.async_fetch_vehicles())
        raise AssertionError("expected SyncUpDriveConnectionError")
    except SyncUpDriveConnectionError as err:
        assert "no cached dashboard" in str(err)


def test_token_strategy_drives_dashboard_poll(fake_session_cls, fake_response_cls):
    """Token strategy: fetch /tokens from the relay, then sign + POST the dashboard
    with the relayed swk token and HA's own PoP (no profile bootstrap, since the relay
    supplied the participant key)."""
    session = fake_session_cls(
        [
            fake_response_cls(status=200, json_data=_TOKENS_BODY),  # GET /tokens
            fake_response_cls(status=200, json_data=_DASHBOARD),  # POST dashboard
        ]
    )
    client = TLifeRelayClient(
        session,
        relay_url=RELAY,
        strategy=RELAY_STRATEGY_TOKEN,
        pop_private_key_pem=PopSigner.generate().private_pem(),
        base_url="https://t-life.t-mobile.com/",
        dashboard_endpoint="syncup/v3/auth/fetch/dashboard",
    )
    vehicles = asyncio.run(client.async_fetch_vehicles())
    assert set(vehicles) == {"veh-1"}

    assert session.calls[0][0] == "GET" and session.calls[0][1].endswith("/tokens")
    assert session.calls[1][0] == "POST"
    assert session.calls[1][1].endswith("/syncup/v3/auth/fetch/dashboard")

    dash_headers = session.calls[1][2]["headers"]
    # The relayed swk token is presented as authorization / x-auth-originator.
    assert dash_headers["authorization"] == "eyJ.swk.token"
    assert dash_headers["x-auth-originator"] == "eyJ.swk.token"
    # Session identity + participant key came from the relay (no profile bootstrap call).
    assert dash_headers["session-id"] == "sess-1"
    assert dash_headers["x-kyobi-participantkey"] == "PK-1"
    assert dash_headers["x-kyobi-deviceid"] == "abcdef0123456789"
    # HA signed the PoP itself (dashboard ehts: http-method;body, no uri).
    dash_ehts = _decode_pop(dash_headers["x-authorization"])["ehts"].split(";")
    assert dash_ehts[-2:] == ["http-method", "body"]


def test_token_strategy_requires_device_key(fake_session_cls, fake_response_cls):
    session = fake_session_cls(
        [
            fake_response_cls(status=200, json_data=_TOKENS_BODY),
            fake_response_cls(status=200, json_data=_DASHBOARD),
        ]
    )
    client = TLifeRelayClient(
        session,
        relay_url=RELAY,
        strategy=RELAY_STRATEGY_TOKEN,
        pop_private_key_pem=None,  # no key -> cannot sign the PoP
        base_url="https://t-life.t-mobile.com/",
        dashboard_endpoint="syncup/v3/auth/fetch/dashboard",
    )
    try:
        asyncio.run(client.async_fetch_vehicles())
        raise AssertionError("expected SyncUpDriveAuthError")
    except SyncUpDriveAuthError as err:
        assert "device key" in str(err)


def test_auto_prefers_data_cache(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data=_DASHBOARD)])
    client = TLifeRelayClient(session, relay_url=RELAY, strategy=RELAY_STRATEGY_AUTO)
    vehicles = asyncio.run(client.async_fetch_vehicles())
    assert set(vehicles) == {"veh-1"}
    # Only the data cache was hit; the token poll was not needed.
    assert len(session.calls) == 1
    assert session.calls[0][1].endswith("/vehicles")


def test_auto_falls_back_to_token_poll(fake_session_cls, fake_response_cls):
    session = fake_session_cls(
        [
            fake_response_cls(status=404, json_data={}),  # GET /vehicles (empty cache)
            fake_response_cls(status=200, json_data=_TOKENS_BODY),  # GET /tokens
            fake_response_cls(status=200, json_data=_DASHBOARD),  # POST dashboard
        ]
    )
    client = TLifeRelayClient(
        session,
        relay_url=RELAY,
        strategy=RELAY_STRATEGY_AUTO,
        pop_private_key_pem=PopSigner.generate().private_pem(),
        base_url="https://t-life.t-mobile.com/",
        dashboard_endpoint="syncup/v3/auth/fetch/dashboard",
    )
    vehicles = asyncio.run(client.async_fetch_vehicles())
    assert set(vehicles) == {"veh-1"}
    assert [c[0] for c in session.calls] == ["GET", "GET", "POST"]
    assert session.calls[0][1].endswith("/vehicles")
    assert session.calls[1][1].endswith("/tokens")


def test_unknown_strategy_defaults_to_auto(fake_session_cls, fake_response_cls):
    session = fake_session_cls([fake_response_cls(status=200, json_data=_DASHBOARD)])
    client = TLifeRelayClient(session, relay_url=RELAY, strategy="bogus")
    vehicles = asyncio.run(client.async_fetch_vehicles())
    assert set(vehicles) == {"veh-1"}
