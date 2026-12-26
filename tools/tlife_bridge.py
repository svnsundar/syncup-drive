#!/usr/bin/env python3
"""Pure-stdlib CLI bridge polling a T-Life endpoint profile into Home Assistant webhooks.

Zero third-party dependencies (uses urllib.request only).
Never stores secrets in code or profile files — tokens are read from environment variables.

Usage:
    export TLIFE_BEARER_TOKEN="your_session_token"
    export HA_WEBHOOK_URL="https://homeassistant.local/api/webhook/<webhook_id>"

    python3 tools/tlife_bridge.py --profile endpoint_profile.json --once --dry-run
    python3 tools/tlife_bridge.py --profile endpoint_profile.json --interval 60
    python3 tools/tlife_bridge.py --profile tools/sample_endpoint_profile.json --fixture my_fixture.json --once --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

INDEX_TOKEN_RE = re.compile(r"([^.\[\]]+)|\[(\d+)\]")

LOCATION_KEYS: frozenset[str] = frozenset(
    {"latitude", "longitude", "accuracy", "speed_mph", "heading", "address", "timestamp"}
)

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _validate_http_url(url: str, label: str = "URL") -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError(f"Invalid {label}: expected http:// or https:// URL, got {url!r}")
    return url


def extract_by_path(data: Any, path: str | None) -> Any:
    """Safely extract a value from nested dicts/lists using dot & index notation."""
    if path is None or path == "":
        return data
    current = data
    for match in INDEX_TOKEN_RE.finditer(path):
        dict_key, list_idx = match.groups()
        if dict_key is not None:
            if isinstance(current, dict) and dict_key in current:
                current = current[dict_key]
            elif isinstance(current, list) and dict_key.isdigit():
                idx = int(dict_key)
                if 0 <= idx < len(current):
                    current = current[idx]
                else:
                    return None
            else:
                return None
        elif list_idx is not None:
            idx = int(list_idx)
            if isinstance(current, list) and 0 <= idx < len(current):
                current = current[idx]
            else:
                return None
    return current


def _safe_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return round(float(value))
    except (TypeError, ValueError):
        return None


def _safe_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "1", "yes", "on", "active", "enabled"}:
            return True
        if low in {"false", "0", "no", "off", "inactive", "disabled"}:
            return False
    return None


def _normalize_dtcs(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [{"code": p.strip()} for p in raw.split(",") if p.strip()]
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    result: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            result.append({"code": item.strip()})
        elif isinstance(item, dict):
            code = item.get("code") or item.get("dtc_code") or item.get("id") or item.get("fault_code")
            if code:
                result.append(
                    {
                        "code": str(code).strip(),
                        "description": item.get("description") or item.get("desc") or item.get("message"),
                        "severity": item.get("severity") or item.get("level"),
                    }
                )
    return result


def _get_field_map(profile: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Support both items_path/field_map (flat) and vehicles_path/fields (nested)."""
    items_path = str(profile.get("items_path", profile.get("vehicles_path", "")) or "")
    raw_fields = profile.get("field_map") or profile.get("fields") or {}
    return items_path, raw_fields if isinstance(raw_fields, dict) else {}


def map_vehicle_item(item: dict[str, Any], field_map: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """Map one raw vehicle dict into HA VehicleState webhook JSON payload format."""
    # Support nested `location` dict in `fields` as well as flat `field_map`.
    def _pick(key: str, nested_parent: str | None = None) -> Any:
        if key in field_map and isinstance(field_map[key], str):
            return extract_by_path(item, field_map[key])
        if nested_parent and isinstance(field_map.get(nested_parent), dict):
            sub_path = field_map[nested_parent].get(key)
            if isinstance(sub_path, str):
                return extract_by_path(item, sub_path)
        return None

    vehicle_id = _pick("vehicle_id") or f"vehicle_{index + 1}"
    name = _pick("name") or str(vehicle_id)

    lat = _safe_float(_pick("latitude", "location"))
    lon = _safe_float(_pick("longitude", "location"))
    accuracy = _safe_float(_pick("accuracy", "location"))
    loc_speed = _safe_float(_pick("speed_mph", "location"))
    heading = _safe_float(_pick("heading", "location"))
    address = _pick("address", "location")
    loc_ts = _pick("timestamp", "location")

    location: dict[str, Any] | None = None
    if any(v is not None for v in (lat, lon, accuracy, loc_speed, heading, address, loc_ts)):
        location = {
            "latitude": lat,
            "longitude": lon,
            "accuracy": accuracy,
            "speed_mph": loc_speed,
            "heading": heading,
            "address": str(address).strip() if address is not None else None,
            "timestamp": str(loc_ts).strip() if loc_ts is not None else None,
        }

    # Handle dtcs as either flat path string or nested config dict {path, code, description, severity}.
    raw_dtcs_spec = field_map.get("dtcs")
    if isinstance(raw_dtcs_spec, dict):
        raw_dtcs = extract_by_path(item, raw_dtcs_spec.get("path"))
    elif isinstance(raw_dtcs_spec, str):
        raw_dtcs = extract_by_path(item, raw_dtcs_spec)
    else:
        raw_dtcs = None

    # Optional last_trip mapping if present in profile.
    last_trip: dict[str, Any] | None = None
    trip_spec = field_map.get("last_trip")
    if isinstance(trip_spec, dict):
        trip_data = {
            "trip_id": extract_by_path(item, trip_spec.get("trip_id")),
            "distance_miles": _safe_float(extract_by_path(item, trip_spec.get("distance_miles"))),
            "duration_seconds": _safe_int(extract_by_path(item, trip_spec.get("duration_seconds"))),
            "max_speed_mph": _safe_float(extract_by_path(item, trip_spec.get("max_speed_mph"))),
            "avg_mpg": _safe_float(extract_by_path(item, trip_spec.get("avg_mpg"))),
            "started_at": extract_by_path(item, trip_spec.get("started_at")),
            "ended_at": extract_by_path(item, trip_spec.get("ended_at")),
        }
        if any(v is not None for v in trip_data.values()):
            last_trip = trip_data

    last_updated = _pick("last_updated") or datetime.now(UTC).isoformat()
    year_val = _safe_int(_pick("year"))
    signal_val = _safe_int(_pick("signal_strength"))
    speed_val = _safe_float(_pick("speed_mph"))
    if speed_val is None and location is not None:
        speed_val = location["speed_mph"]

    payload: dict[str, Any] = {
        "vehicle_id": str(vehicle_id),
        "name": str(name),
        "vin": str(_pick("vin")) if _pick("vin") is not None else None,
        "make": str(_pick("make")) if _pick("make") is not None else None,
        "model": str(_pick("model")) if _pick("model") is not None else None,
        "year": year_val,
        "device_id": str(_pick("device_id")) if _pick("device_id") is not None else None,
        "device_model": str(_pick("device_model")) if _pick("device_model") is not None else None,
        "location": location,
        "fuel_level_pct": _safe_float(_pick("fuel_level_pct")),
        "battery_voltage": _safe_float(_pick("battery_voltage")),
        "odometer_miles": _safe_float(_pick("odometer_miles")),
        "speed_mph": speed_val,
        "ignition_on": _safe_bool(_pick("ignition_on")),
        "is_parked": _safe_bool(_pick("is_parked")),
        "is_online": _safe_bool(_pick("is_online")),
        "check_engine_on": _safe_bool(_pick("check_engine_on")),
        "low_battery": _safe_bool(_pick("low_battery")),
        "disturbance_alert": _safe_bool(_pick("disturbance_alert")),
        "tow_alert": _safe_bool(_pick("tow_alert")),
        "dtcs": _normalize_dtcs(raw_dtcs),
        "last_trip": last_trip,
        "signal_strength": signal_val,
        "last_updated": str(last_updated),
    }
    return payload


def map_response_to_webhook_payloads(profile: dict[str, Any], raw_response: Any) -> list[dict[str, Any]]:
    """Transform a raw API JSON response into a list of HA webhook VehicleState payloads."""
    items_path, field_map = _get_field_map(profile)
    extracted = extract_by_path(raw_response, items_path)
    if isinstance(extracted, dict):
        items = [extracted]
    elif isinstance(extracted, list):
        items = [x for x in extracted if isinstance(x, dict)]
    else:
        return []
    return [map_vehicle_item(item, field_map, idx) for idx, item in enumerate(items)]


def _build_ssl_context(insecure: bool) -> ssl.SSLContext | None:
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _refresh_oauth_token(profile: dict[str, Any], timeout: int, insecure: bool) -> str:
    token_url = os.environ.get("TLIFE_TOKEN_URL") or str(profile.get("token_url") or "")
    client_id = os.environ.get("TLIFE_CLIENT_ID") or str(profile.get("client_id") or "")
    refresh_token = os.environ.get("TLIFE_REFRESH_TOKEN", "")
    client_secret = os.environ.get("TLIFE_CLIENT_SECRET", "")
    if not token_url or not refresh_token:
        raise RuntimeError(
            "auth_mode is oauth2_refresh but TLIFE_TOKEN_URL/TLIFE_REFRESH_TOKEN are not set."
        )
    _validate_http_url(token_url, "token_url")
    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    if client_id:
        form["client_id"] = client_id
    if client_secret:
        form["client_secret"] = client_secret
    req = urllib.request.Request(
        token_url,
        data=urlencode(form).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context(insecure)) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    access_token = data.get("access_token")
    if not access_token:
        raise RuntimeError("OAuth2 refresh response did not contain access_token.")
    return str(access_token)


def fetch_source_payload(
    profile: dict[str, Any],
    *,
    token_env: str = "TLIFE_BEARER_TOKEN",
    timeout: int = 15,
    insecure: bool = False,
) -> Any:
    """Fetch raw JSON from the configured endpoint profile."""
    base_url = str(profile.get("base_url") or "").rstrip("/")
    endpoint = str(profile.get("vehicles_endpoint") or "")
    if not base_url:
        raise ValueError("Profile is missing base_url.")
    full_url = f"{base_url}/{endpoint.lstrip('/')}" if endpoint else base_url
    _validate_http_url(full_url, "vehicles endpoint URL")

    headers = {str(k): str(v) for k, v in (profile.get("headers") or {}).items()}
    headers.setdefault("Accept", "application/json")

    auth_mode = str(profile.get("auth_mode") or "none").lower()
    if auth_mode == "bearer":
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise RuntimeError(
                f"auth_mode is 'bearer' but environment variable {token_env} is not set."
            )
        headers["Authorization"] = f"Bearer {token}"
    elif auth_mode == "oauth2_refresh":
        token = os.environ.get(token_env, "").strip() or _refresh_oauth_token(
            profile, timeout=timeout, insecure=insecure
        )
        headers["Authorization"] = f"Bearer {token}"

    method = str(profile.get("http_method") or "GET").upper()
    req = urllib.request.Request(full_url, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context(insecure)) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_webhook_payload(
    webhook_url: str,
    payload: dict[str, Any],
    *,
    webhook_secret: str | None = None,
    timeout: int = 15,
    insecure: bool = False,
) -> int:
    """POST a VehicleState JSON payload to Home Assistant's syncup_drive webhook."""
    _validate_http_url(webhook_url, "webhook URL")
    headers = {"Content-Type": "application/json"}
    if webhook_secret:
        headers["X-Webhook-Secret"] = webhook_secret
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context(insecure)) as resp:
        return int(resp.status)


def run_cycle(
    profile: dict[str, Any],
    *,
    webhook_url: str | None,
    webhook_secret: str | None,
    token_env: str,
    fixture_path: Path | None,
    dry_run: bool,
    timeout: int,
    insecure: bool,
    verbose: bool,
) -> list[dict[str, Any]]:
    """Execute one fetch -> map -> POST cycle and return mapped payloads."""
    if fixture_path is not None:
        raw_response = json.loads(fixture_path.read_text(encoding="utf-8"))
    else:
        raw_response = fetch_source_payload(
            profile, token_env=token_env, timeout=timeout, insecure=insecure
        )

    payloads = map_response_to_webhook_payloads(profile, raw_response)
    if not payloads:
        print("[tlife-bridge] Warning: no vehicle objects matched items_path.", file=sys.stderr)
        return payloads

    for vehicle_payload in payloads:
        if dry_run:
            print(json.dumps(vehicle_payload, indent=2))
            continue
        if not webhook_url:
            raise ValueError("Missing --webhook-url (or HA_WEBHOOK_URL env var) for live POST.")
        status = post_webhook_payload(
            webhook_url,
            vehicle_payload,
            webhook_secret=webhook_secret,
            timeout=timeout,
            insecure=insecure,
        )
        if verbose or status >= 300:
            print(
                f"[tlife-bridge] POST {vehicle_payload['vehicle_id']} -> HTTP {status}",
                file=sys.stderr,
            )
    return payloads


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Poll a SyncUP DRIVE T-Life endpoint profile and forward VehicleState JSON to Home Assistant."
    )
    parser.add_argument("--profile", type=Path, required=True, help="Path to endpoint_profile.json.")
    parser.add_argument(
        "--webhook-url",
        type=str,
        default=os.environ.get("HA_WEBHOOK_URL"),
        help="Home Assistant webhook URL (or set HA_WEBHOOK_URL env var).",
    )
    parser.add_argument(
        "--webhook-secret-env",
        type=str,
        default="HA_WEBHOOK_SECRET",
        help="Optional env var name containing X-Webhook-Secret value.",
    )
    parser.add_argument(
        "--token-env",
        type=str,
        default="TLIFE_BEARER_TOKEN",
        help="Env var name containing the Bearer token (default: TLIFE_BEARER_TOKEN).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=None,
        help="Optional local JSON response fixture instead of calling the live API.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print mapped payloads without POSTing.")
    parser.add_argument("--once", action="store_true", help="Run a single poll/map cycle and exit.")
    parser.add_argument("--interval", type=int, default=60, help="Polling interval in seconds (default: 60).")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds (default: 15).")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    parser.add_argument("--verbose", action="store_true", help="Log each POST status.")
    args = parser.parse_args(argv)

    if not args.profile.exists():
        print(f"Error: profile not found: {args.profile}", file=sys.stderr)
        return 1
    if args.fixture is not None and not args.fixture.exists():
        print(f"Error: fixture not found: {args.fixture}", file=sys.stderr)
        return 1
    if not args.dry_run and not args.webhook_url:
        print("Error: --webhook-url (or HA_WEBHOOK_URL) is required unless --dry-run is set.", file=sys.stderr)
        return 1
    if args.interval < 5:
        print("Error: --interval must be >= 5 seconds.", file=sys.stderr)
        return 1

    profile = json.loads(args.profile.read_text(encoding="utf-8"))
    webhook_secret = os.environ.get(args.webhook_secret_env) or None

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    while not _STOP_REQUESTED:
        try:
            run_cycle(
                profile,
                webhook_url=args.webhook_url,
                webhook_secret=webhook_secret,
                token_env=args.token_env,
                fixture_path=args.fixture,
                dry_run=args.dry_run,
                timeout=args.timeout,
                insecure=args.insecure,
                verbose=args.verbose,
            )
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as err:
            print(f"[tlife-bridge] Network error: {err}", file=sys.stderr)
            if args.once:
                return 2
        except Exception as err:
            print(f"[tlife-bridge] Error: {err}", file=sys.stderr)
            if args.once:
                return 1

        if args.once:
            break

        for _ in range(args.interval):
            if _STOP_REQUESTED:
                break
            time.sleep(1)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
