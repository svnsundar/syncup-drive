"""Constants for the T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

from typing import Any, Final

DOMAIN: Final = "syncup_drive"

PLATFORMS: Final[list[str]] = [
    "device_tracker",
    "sensor",
    "binary_sensor",
]

# Operating mode. The integration now has a single, self-guided mode that logs in
# to T-Mobile ID, self-provisions its own device key, and polls the T-Life API.
# (The former ``demo`` and ``webhook`` push modes were removed.)
MODE_TLIFE_API: Final = "tlife_api"

OPERATING_MODES: Final[list[str]] = [MODE_TLIFE_API]

# Authentication modes for tlife_api
AUTH_NONE: Final = "none"
AUTH_BEARER: Final = "bearer"
AUTH_OAUTH2_REFRESH: Final = "oauth2_refresh"
# Sender-constrained T-Life auth: access token + per-request PoP (x-authorization).
AUTH_TLIFE_POP: Final = "tlife_pop"
# App-host relay: a local service (fed by the real T-Life app on a donor phone)
# supplies the live ``swk`` id_token + session-id, or decoded dashboard data. HA does
# not mint; it polls the relay. See docs/APPHOST_RELAY.md.
AUTH_TLIFE_RELAY: Final = "tlife_relay"

AUTH_MODES: Final[list[str]] = [
    AUTH_NONE,
    AUTH_BEARER,
    AUTH_OAUTH2_REFRESH,
    AUTH_TLIFE_POP,
    AUTH_TLIFE_RELAY,
]

# --- T-Life (com.tmobile.tuesdays) SyncUP DRIVE backend --------------------------
# Hosts and paths reverse-engineered from a decrypted 12.6.1 capture; see
# docs/TLIFE_RECON_FINDINGS.md. These are observed endpoints, not guesses.
TLIFE_BASE_URL: Final = "https://t-life.t-mobile.com/"
TLIFE_DAT_BASE_URL: Final = "https://brass.account.t-mobile.com/"

# syncup/v3/auth/* endpoints (relative to TLIFE_BASE_URL)
TLIFE_EP_DASHBOARD: Final = "syncup/v3/auth/fetch/dashboard"
TLIFE_EP_THING_BY_ID: Final = "syncup/v3/auth/fetch/thingsById/{thing_id}"
TLIFE_EP_LOCATION_HISTORY: Final = "syncup/v3/auth/fetch/location-history"
TLIFE_EP_TRIP: Final = "syncup/v3/auth/drive/things/{thing_id}/trips/{trip_id}"
TLIFE_EP_SIGNALR_NEGOTIATE: Final = "syncup/v3/auth/signalr/negotiate"

# Profile bootstrap (relative to TLIFE_BASE_URL): its response header
# ``x-kyobi-participantkey`` is required (and PoP-signed) on every syncup/v3 data call.
TLIFE_EP_PROFILE: Final = "profile/v2/fetch/profile"
TLIFE_PROFILE_BODY: Final = '{"additionalProductNames":["CX_EDGE_UNIVERSAL_ID"],"ageSignal":"NA"}'

# Auth header names used by the T-Life gateway.
TLIFE_HDR_AUTHORIZATION: Final = "authorization"
TLIFE_HDR_ORIGINATOR: Final = "x-auth-originator"
TLIFE_HDR_POP: Final = "x-authorization"
TLIFE_HDR_SUBSCRIPTION_KEY: Final = "x-subscription-key"

# Configuration & options keys
CONF_MODE: Final = "mode"
CONF_NAME: Final = "name"
CONF_SCAN_INTERVAL: Final = "scan_interval"

CONF_BASE_URL: Final = "base_url"
CONF_VEHICLES_ENDPOINT: Final = "vehicles_endpoint"
CONF_HTTP_METHOD: Final = "http_method"
CONF_AUTH_MODE: Final = "auth_mode"
CONF_TOKEN: Final = "token"
CONF_REFRESH_TOKEN: Final = "refresh_token"
CONF_CLIENT_ID: Final = "client_id"
CONF_CLIENT_SECRET: Final = "client_secret"
CONF_TOKEN_URL: Final = "token_url"
CONF_TOKEN_SCOPE: Final = "token_scope"
CONF_HEADERS: Final = "headers"
CONF_REQUEST_TIMEOUT: Final = "request_timeout"
CONF_VERIFY_SSL: Final = "verify_ssl"
CONF_ENDPOINT_PROFILE: Final = "endpoint_profile"
CONF_ENDPOINT_PROFILE_PATH: Final = "endpoint_profile_path"

# T-Life PoP auth material (auth_mode == AUTH_TLIFE_POP)
CONF_POP_PRIVATE_KEY: Final = "pop_private_key"
CONF_SUBSCRIPTION_KEY: Final = "subscription_key"
CONF_ORIGINATOR_TOKEN: Final = "originator_token"
CONF_SSO_SESSION_ID: Final = "sso_session_id"
CONF_USER_ID: Final = "user_id"
# Self-provisioned device-attestation material (headless DAT + id_token refresh).
CONF_DAT: Final = "dat"  # 8-day device-attestation token (ras/v3/token authorization)
CONF_DH_PRIVATE_KEY: Final = "dh_private_key"  # MODP group-14 DH key (Device_PK)
CONF_DAT_DEVICE_ID: Final = "dat_device_id"  # base64 urn:gsma:imei x-device-id handle
CONF_DEVICE_AUTH_PRIVATE_KEY: Final = "device_auth_private_key"  # swk deviceAssertion key

# SyncUP data-call session material (obtained headlessly, PoP-signed on every call).
CONF_SESSION_ID: Final = "session_id"  # ras/v3/token ``session_number`` resp header
CONF_PARTICIPANT_KEY: Final = "participant_key"  # profile ``x-kyobi-participantkey``
CONF_KYOBI_DEVICE_ID: Final = "kyobi_device_id"  # client-generated 16-hex x-kyobi-deviceid

# App-host relay (auth_mode == AUTH_TLIFE_RELAY). The relay is a local service the
# owner runs next to the real T-Life app on a donor phone; it captures the app's live
# ``swk`` credentials and/or decoded dashboard data and serves them over localhost HTTP.
CONF_RELAY_URL: Final = "relay_url"  # base URL of the local relay, e.g. http://127.0.0.1:8787
CONF_RELAY_STRATEGY: Final = "relay_strategy"  # "data" | "token" | "auto"
CONF_RELAY_AUTH_TOKEN: Final = "relay_auth_token"  # optional shared secret for the relay

# Relay strategies.
RELAY_STRATEGY_DATA: Final = "data"  # consume the relay's decoded dashboard cache (key-free)
RELAY_STRATEGY_TOKEN: Final = "token"  # poll the API directly with the relayed swk token
RELAY_STRATEGY_AUTO: Final = "auto"  # prefer the data cache; fall back to the token poll
RELAY_STRATEGIES: Final[list[str]] = [
    RELAY_STRATEGY_DATA,
    RELAY_STRATEGY_TOKEN,
    RELAY_STRATEGY_AUTO,
]

DEFAULT_RELAY_URL: Final = "http://127.0.0.1:8787"
# Default to the key-free data cache: the ``token`` strategy is proven non-viable
# (2026-12-28 live — the gateway bind-checks the PoP against the token's ``cnf``, which is
# the app's in-keystore key, so an HA-signed PoP is rejected 400 "PoP token invalid"). See
# docs/APPHOST_RELAY.md.
DEFAULT_RELAY_STRATEGY: Final = RELAY_STRATEGY_DATA

CONF_REDACT_COORDINATES: Final = "redact_coordinates"

# Defaults
DEFAULT_NAME: Final = "SyncUP DRIVE"
DEFAULT_SCAN_INTERVAL: Final = 60
MIN_SCAN_INTERVAL: Final = 15
MAX_SCAN_INTERVAL: Final = 3600
DEFAULT_HTTP_METHOD: Final = "GET"
DEFAULT_REQUEST_TIMEOUT: Final = 15
DEFAULT_VERIFY_SSL: Final = True
DEFAULT_REDACT_COORDINATES: Final = True

HTTP_METHODS: Final[list[str]] = ["GET", "POST"]

# Services
SERVICE_REFRESH: Final = "refresh"

# Storage
STORAGE_VERSION: Final = 1
STORAGE_KEY_PREFIX: Final = f"{DOMAIN}.state"

# Diagnostics redaction keys
TO_REDACT_CONFIG: Final[set[str]] = {
    CONF_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_CLIENT_SECRET,
    CONF_HEADERS,
    CONF_POP_PRIVATE_KEY,
    CONF_SUBSCRIPTION_KEY,
    CONF_ORIGINATOR_TOKEN,
    CONF_SSO_SESSION_ID,
    CONF_USER_ID,
    CONF_DAT,
    CONF_DH_PRIVATE_KEY,
    CONF_DAT_DEVICE_ID,
    CONF_DEVICE_AUTH_PRIVATE_KEY,
    CONF_SESSION_ID,
    CONF_PARTICIPANT_KEY,
    CONF_KYOBI_DEVICE_ID,
    CONF_RELAY_AUTH_TOKEN,
    "access_token",
    "authorization",
    "x-api-key",
    "api_key",
    "cookie",
    "set-cookie",
    "password",
    "secret",
}

TO_REDACT_DATA: Final[set[str]] = {
    "vin",
    "device_id",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "password",
    "secret",
}

TO_REDACT_COORDS: Final[set[str]] = {
    "latitude",
    "longitude",
    "address",
    "lat",
    "lon",
    "lng",
}

# Placeholder default endpoint profile.
# Intentionally contains NO hardcoded/guessed T-Mobile API URLs.
# Users can populate this directly or import a profile generated by tools/har_to_adapter.py.
DEFAULT_ENDPOINT_PROFILE: Final[dict[str, Any]] = {
    "vehicles_path": "vehicles",
    "fields": {
        "vehicle_id": "id",
        "name": "name",
        "vin": "vin",
        "make": "make",
        "model": "model",
        "year": "year",
        "device_id": "device_id",
        "device_model": "device_model",
        "location": {
            "latitude": "location.latitude",
            "longitude": "location.longitude",
            "accuracy": "location.accuracy",
            "speed_mph": "location.speed_mph",
            "heading": "location.heading",
            "address": "location.address",
            "timestamp": "location.timestamp",
        },
        "fuel_level_pct": "fuel_level_pct",
        "battery_voltage": "battery_voltage",
        "odometer_miles": "odometer_miles",
        "speed_mph": "speed_mph",
        "ignition_on": "ignition_on",
        "is_parked": "is_parked",
        "is_online": "is_online",
        "check_engine_on": "check_engine_on",
        "low_battery": "low_battery",
        "disturbance_alert": "disturbance_alert",
        "tow_alert": "tow_alert",
        "dtcs": {
            "path": "dtcs",
            "code": "code",
            "description": "description",
            "severity": "severity",
        },
        "last_trip": {
            "trip_id": "last_trip.trip_id",
            "distance_miles": "last_trip.distance_miles",
            "duration_seconds": "last_trip.duration_seconds",
            "max_speed_mph": "last_trip.max_speed_mph",
            "avg_mpg": "last_trip.avg_mpg",
            "started_at": "last_trip.started_at",
            "ended_at": "last_trip.ended_at",
        },
        "signal_strength": "signal_strength",
        "last_updated": "last_updated",
    },
}
