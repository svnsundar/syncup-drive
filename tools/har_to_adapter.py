#!/usr/bin/env python3
"""Convert a .har export or mitm_syncup_capture JSONL log into an HA endpoint profile.

Pure standard library Python 3.12 — zero third-party dependencies.

Usage:
    python3 tools/har_to_adapter.py syncup_capture.jsonl \
        --profile-out endpoint_profile.json \
        --fixture-out redacted_fixture.json

    python3 tools/har_to_adapter.py tlife_session.har --rank-only
    python3 tools/har_to_adapter.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Allow importing redaction helpers from sibling module whether invoked as script or package.
try:
    from tools.mitm_syncup_capture import (
        REDACTED,
        redact_headers,
        redact_payload,
        redact_url,
    )
except ImportError:  # pragma: no cover - direct script execution
    _TOOLS_DIR = str(Path(__file__).resolve().parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from mitm_syncup_capture import (  # type: ignore[no-redef]
        REDACTED,
        redact_headers,
        redact_payload,
        redact_url,
    )

CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
INDEX_TOKEN_RE = re.compile(r"([^.\[\]]+)|\[(\d+)\]")
STATIC_EXT_RE = re.compile(
    r"\.(js|mjs|css|png|jpg|jpeg|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|map|pdf)$",
    re.IGNORECASE,
)

# Weighted telemetry keywords for ranking candidate endpoints.
KEYWORD_WEIGHTS: dict[str, int] = {
    "vin": 6,
    "odometer": 6,
    "mileage": 5,
    "fuel": 5,
    "battery": 5,
    "voltage": 5,
    "dtc": 6,
    "dtcs": 6,
    "ignition": 5,
    "syncup": 6,
    "latitude": 4,
    "longitude": 4,
    "lat": 3,
    "lon": 3,
    "lng": 3,
    "vehicle": 4,
    "vehicles": 4,
    "trip": 3,
    "trips": 3,
    "location": 3,
    "parked": 4,
    "tow": 4,
    "disturbance": 4,
    "check_engine": 5,
    "engine": 2,
    "speed": 2,
    "heading": 2,
    "address": 1,
    "signal": 1,
    "online": 1,
    "mdi": 4,
}

URL_PATH_BONUS_KEYWORDS: tuple[str, ...] = (
    "vehicle",
    "syncup",
    "obd",
    "telemetry",
    "trip",
    "location",
    "locate",
    "garage",
    "diagnostic",
    "fleet",
    "track",
)

# Canonical HA field_map keys mapped to alias substrings (normalized snake_case)
# ordered from most specific to more generic.
FIELD_ALIASES: dict[str, tuple[tuple[str, int], ...]] = {
    "vehicle_id": (
        ("vehicle_id", 10),
        ("vehicleid", 10),
        ("id", 5),
        ("uuid", 4),
    ),
    "name": (
        ("display_name", 10),
        ("nickname", 10),
        ("vehicle_name", 10),
        ("friendly_name", 9),
        ("label", 6),
        ("name", 5),
    ),
    "vin": (
        ("vin", 10),
        ("vehicle_identification_number", 10),
    ),
    "make": (
        ("vehicle.make", 10),
        ("make", 9),
        ("manufacturer", 7),
        ("brand", 6),
    ),
    "model": (
        ("vehicle.model", 10),
        ("model_name", 9),
        ("model", 8),
    ),
    "year": (
        ("vehicle.year", 10),
        ("model_year", 10),
        ("year", 8),
    ),
    "device_id": (
        ("device_id", 10),
        ("device.id", 10),
        ("tracker_id", 9),
        ("dongle_id", 9),
        ("imei", 6),
        ("serial", 5),
    ),
    "device_model": (
        ("device_model", 10),
        ("device.model", 10),
        ("hardware_model", 9),
        ("hw_model", 8),
    ),
    "latitude": (
        ("location.latitude", 12),
        ("location.lat", 12),
        ("position.lat", 11),
        ("gps.lat", 11),
        ("latitude", 10),
        ("lat", 8),
    ),
    "longitude": (
        ("location.longitude", 12),
        ("location.lon", 12),
        ("location.lng", 12),
        ("position.lon", 11),
        ("gps.lon", 11),
        ("longitude", 10),
        ("lng", 8),
        ("lon", 8),
    ),
    "accuracy": (
        ("location.accuracy", 11),
        ("gps_accuracy", 10),
        ("accuracy_meters", 10),
        ("accuracy", 8),
        ("hdop", 6),
    ),
    "speed_mph": (
        ("speed_mph", 12),
        ("location.speed", 9),
        ("telemetry.speed", 10),
        ("current_speed", 9),
        ("speed", 7),
    ),
    "heading": (
        ("location.heading", 11),
        ("heading", 9),
        ("bearing", 8),
        ("course", 7),
    ),
    "address": (
        ("formatted_address", 11),
        ("street_address", 10),
        ("location.address", 11),
        ("address", 8),
    ),
    "fuel_level_pct": (
        ("fuel_level_pct", 12),
        ("fuel_level_percent", 12),
        ("fuel_percent", 11),
        ("fuel_pct", 11),
        ("fuel_level", 10),
        ("fuel", 6),
    ),
    "battery_voltage": (
        ("battery_voltage", 12),
        ("battery.voltage", 12),
        ("batt_voltage", 11),
        ("voltage", 9),
        ("mdi_obd_battery", 10),
    ),
    "odometer_miles": (
        ("odometer_miles", 12),
        ("odometer.value", 10),
        ("odometer", 10),
        ("mileage_miles", 10),
        ("mileage", 9),
        ("total_distance", 7),
    ),
    "ignition_on": (
        ("ignition_on", 12),
        ("ignition_status", 10),
        ("ignition.state", 10),
        ("ignition", 8),
        ("engine_running", 8),
    ),
    "is_parked": (
        ("is_parked", 12),
        ("parked", 10),
        ("parking_status", 8),
    ),
    "is_online": (
        ("is_online", 12),
        ("online", 9),
        ("connected", 8),
        ("device.online", 10),
    ),
    "check_engine_on": (
        ("check_engine_on", 12),
        ("check_engine_light", 12),
        ("check_engine", 10),
        ("mil_status", 10),
        ("mil_on", 10),
        ("malfunction_indicator", 9),
    ),
    "low_battery": (
        ("low_battery_alert", 12),
        ("low_battery", 11),
        ("battery_low", 10),
    ),
    "disturbance_alert": (
        ("disturbance_alert", 12),
        ("disturbance", 10),
        ("bump_alert", 9),
        ("tamper_alert", 9),
    ),
    "tow_alert": (
        ("tow_alert", 12),
        ("towing_alert", 11),
        ("tow", 8),
    ),
    "dtcs": (
        ("diagnostics.dtcs", 12),
        ("trouble_codes", 11),
        ("fault_codes", 11),
        ("dtc_codes", 11),
        ("dtcs", 10),
        ("dtc", 8),
    ),
    "signal_strength": (
        ("signal_strength", 12),
        ("rssi", 10),
        ("cell_signal", 10),
        ("signal", 7),
    ),
    "last_updated": (
        ("last_updated", 12),
        ("updated_at", 11),
        ("last_seen", 10),
        ("timestamp", 8),
        ("recorded_at", 8),
    ),
}

BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "ignition_on",
        "is_parked",
        "is_online",
        "check_engine_on",
        "low_battery",
        "disturbance_alert",
        "tow_alert",
    }
)
NUMERIC_FIELDS: frozenset[str] = frozenset(
    {
        "latitude",
        "longitude",
        "accuracy",
        "speed_mph",
        "heading",
        "fuel_level_pct",
        "battery_voltage",
        "odometer_miles",
        "signal_strength",
        "year",
    }
)
# Exclude these parent-object tokens when picking device_id vs vehicle_id.
NEGATIVE_PATH_HINTS: dict[str, tuple[str, ...]] = {
    "vehicle_id": ("device", "trip", "owner", "account", "user", "dtc"),
    "name": ("make", "model", "owner", "user", "driver", "street", "city", "first", "last"),
    "model": ("device", "hardware", "hw", "tracker", "dongle"),
    "battery_voltage": ("level", "low", "pct", "percent", "health"),
    "fuel_level_pct": ("type", "economy", "consumption", "mpg", "capacity", "used"),
    "address": ("email", "ip", "mac"),
    "speed_mph": ("max", "avg", "average", "limit"),
    "last_updated": ("location", "trip", "start", "end"),
}


def _normalize_token(text: str) -> str:
    return CAMEL_SPLIT_RE.sub(r"\1_\2", text).lower()


def extract_by_path(data: Any, path: str | None) -> Any:
    """Safely extract a value from nested dicts/lists using dot & index notation.

    Supports paths like ``"data.vehicles[0].location.lat"``, ``"items.0.id"``, or
    ``""`` / ``None`` to return ``data`` unchanged. Never uses ``eval``.
    """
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


def _parse_json_maybe(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def _headers_list_to_dict(headers: Any) -> dict[str, str]:
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items()}
    result: dict[str, str] = {}
    if isinstance(headers, list):
        for item in headers:
            if isinstance(item, dict) and "name" in item:
                result[str(item["name"])] = str(item.get("value", ""))
    return result


def _jsonl_record_to_entry(obj: dict[str, Any]) -> dict[str, Any]:
    """Convert a single mitm_syncup_capture JSONL record into a normalized entry."""
    return {
        "method": str(obj.get("method", "GET")).upper(),
        "url": str(obj.get("url", "")),
        "status_code": int(obj.get("status_code", 0) or 0),
        "request_headers": _headers_list_to_dict(obj.get("request_headers")),
        "response_headers": _headers_list_to_dict(obj.get("response_headers")),
        "response_body": _parse_json_maybe(obj.get("response_body")),
    }


def _looks_like_jsonl_record(obj: Any) -> bool:
    """Return True if a parsed JSON dict matches a mitm_syncup_capture record."""
    return isinstance(obj, dict) and {"method", "url", "status_code", "response_body"} <= obj.keys()


def load_capture(input_path: Path) -> list[dict[str, Any]]:
    """Load entries from a .har file, mitm_syncup_capture JSONL, or single JSON body."""
    raw = input_path.read_text(encoding="utf-8")
    stripped = raw.strip()
    if not stripped:
        return []

    # Try full JSON first (.har, single-record JSONL, or standalone JSON response).
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict) and isinstance(parsed.get("log", {}).get("entries"), list):
        entries: list[dict[str, Any]] = []
        for item in parsed["log"]["entries"]:
            if not isinstance(item, dict):
                continue
            req = item.get("request") or {}
            resp = item.get("response") or {}
            content = resp.get("content") or {}
            body = _parse_json_maybe(content.get("text"))
            entries.append(
                {
                    "method": str(req.get("method", "GET")).upper(),
                    "url": str(req.get("url", "")),
                    "status_code": int(resp.get("status", 0) or 0),
                    "request_headers": _headers_list_to_dict(req.get("headers")),
                    "response_headers": _headers_list_to_dict(resp.get("headers")),
                    "response_body": body,
                }
            )
        return entries

    # Handle single-record JSONL files (which are also valid single JSON objects).
    if isinstance(parsed, dict) and (
        input_path.suffix.lower() == ".jsonl" or _looks_like_jsonl_record(parsed)
    ):
        return [_jsonl_record_to_entry(parsed)]

    if isinstance(parsed, (dict, list)):
        return [
            {
                "method": "GET",
                "url": "https://api.example.invalid/v1/vehicles",
                "status_code": 200,
                "request_headers": {},
                "response_headers": {"Content-Type": "application/json"},
                "response_body": parsed,
            }
        ]

    # Fall back to multi-line JSONL (mitm_syncup_capture.py output).
    entries = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            continue
        entries.append(_jsonl_record_to_entry(obj))
    return entries


def _collect_keys(obj: Any, max_depth: int = 8) -> set[str]:
    keys: set[str] = set()

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                keys.add(str(k))
                _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:10]:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return keys


def score_endpoint(entry: dict[str, Any]) -> tuple[int, list[str]]:
    """Score a capture entry for likelihood of containing vehicle telemetry JSON."""
    url = str(entry.get("url", ""))
    parts = urlsplit(url)
    path_l = parts.path.lower()
    status = int(entry.get("status_code", 0) or 0)
    body = entry.get("response_body")

    if STATIC_EXT_RE.search(path_l):
        return -25, []
    if body is None or not isinstance(body, (dict, list)):
        return -15, []

    score = 0
    matched: set[str] = set()

    if 200 <= status < 300:
        score += 3
    elif status >= 400:
        score -= 10

    for kw in URL_PATH_BONUS_KEYWORDS:
        if kw in path_l:
            score += 4
            matched.add(f"path:{kw}")

    raw_keys = _collect_keys(body)
    for raw_key in raw_keys:
        norm = _normalize_token(raw_key)
        tokens = [t for t in re.split(r"[_\-.]+", norm) if t]
        token_set = set(tokens)
        for kw, weight in KEYWORD_WEIGHTS.items():
            if kw in token_set or (len(kw) >= 4 and kw in norm):
                score += weight
                matched.add(kw)

    # Bonus if it looks like a list of vehicle dicts.
    items_path = infer_items_path(body)
    candidate_items = extract_by_path(body, items_path)
    if isinstance(candidate_items, list) and candidate_items and isinstance(candidate_items[0], dict):
        score += 5

    return score, sorted(matched)


def rank_endpoints(entries: list[dict[str, Any]], top_n: int = 10) -> list[dict[str, Any]]:
    """Return top_n capture entries sorted by telemetry relevance score descending."""
    scored: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        score, keywords = score_endpoint(entry)
        scored.append(
            {
                "index": idx,
                "score": score,
                "matched_keywords": keywords,
                "entry": entry,
            }
        )
    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored[:top_n]


def _score_dict_as_vehicle(item: dict[str, Any]) -> int:
    keys_norm = [_normalize_token(k) for k in _collect_keys(item, max_depth=4)]
    joined = " ".join(keys_norm)
    score = 0
    for kw, weight in KEYWORD_WEIGHTS.items():
        if re.search(rf"(^|[^a-z0-9]){re.escape(kw)}([^a-z0-9]|$)", joined):
            score += weight
    if any(k in item for k in ("id", "vehicleId", "vehicle_id", "vin")):
        score += 4
    return score


def infer_items_path(payload: Any) -> str:
    """Infer the dot-path to the list of vehicle objects inside a JSON response."""
    if isinstance(payload, list):
        return ""
    if not isinstance(payload, dict):
        return ""

    candidates: list[tuple[int, int, str]] = []

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 4:
            return
        if isinstance(node, list) and node:
            dict_items = [x for x in node[:5] if isinstance(x, dict)]
            if dict_items:
                best_score = max(_score_dict_as_vehicle(d) for d in dict_items)
                # Prefer shallower paths on ties and known vehicle list names.
                last_seg = _normalize_token(path.split(".")[-1]) if path else ""
                if last_seg in {"vehicles", "vehicle_list", "cars", "devices", "items", "results", "data"}:
                    best_score += 4
                candidates.append((best_score, -depth, path))
        elif isinstance(node, dict):
            for k, v in node.items():
                child_path = f"{path}.{k}" if path else str(k)
                _walk(v, child_path, depth + 1)

    _walk(payload, "", 0)
    if candidates:
        candidates.sort(key=lambda t: (t[0], t[1]), reverse=True)
        if candidates[0][0] > 0:
            return candidates[0][2]
    return ""


def _flatten_paths(obj: Any, prefix: str = "", max_depth: int = 5) -> list[tuple[str, Any]]:
    """Flatten JSON object into (dot_path, value) tuples for field mapping."""
    items: list[tuple[str, Any]] = []
    if max_depth < 0:
        return items
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                items.extend(_flatten_paths(v, path, max_depth - 1))
            elif isinstance(v, list):
                # Keep list path itself (important for `dtcs`) and sample first dict if nested.
                items.append((path, v))
                if v and isinstance(v[0], dict) and len(prefix.split(".")) < 2:
                    items.extend(_flatten_paths(v[0], f"{path}[0]", max_depth - 2))
            else:
                items.append((path, v))
    return items


def _score_path_for_field(field: str, path: str, value: Any) -> int:
    norm_path = _normalize_token(path)
    segments = [s for s in re.split(r"[.\[\]]+", norm_path) if s and not s.isdigit()]
    leaf = segments[-1] if segments else norm_path
    score = 0

    for alias, weight in FIELD_ALIASES.get(field, ()):
        if "." in alias:
            if norm_path.endswith(alias):
                score = max(score, weight + 3)
            elif alias in norm_path:
                score = max(score, weight)
        elif leaf == alias:
            score = max(score, weight + 2)
        elif alias in segments:
            score = max(score, weight)
        elif len(alias) >= 5 and alias in leaf:
            score = max(score, weight - 2)

    if score <= 0:
        return 0

    # Penalize misleading parent segments (e.g., device.id for vehicle_id).
    for neg in NEGATIVE_PATH_HINTS.get(field, ()):
        if any(neg == seg or (len(neg) >= 4 and neg in seg) for seg in segments[:-1]):
            score -= 6
        elif neg == leaf and field != "speed_mph":
            score -= 4
        elif field == "speed_mph" and neg in leaf:
            score -= 5

    # Light preference for shallower paths.
    score -= max(0, len(segments) - 2)

    # Type sanity adjustments.
    if field in BOOL_FIELDS:
        if isinstance(value, bool):
            score += 3
        elif isinstance(value, (dict, list)):
            score = 0
    elif field in NUMERIC_FIELDS:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            score += 3
            if field == "year" and 1980 <= float(value) <= 2035:
                score += 2
            elif (field == "latitude" and -90.0 <= float(value) <= 90.0) or (
                field == "longitude" and -180.0 <= float(value) <= 180.0
            ):
                score += 1
        elif isinstance(value, (bool, dict, list)):
            score = 0
    elif field == "dtcs":
        if isinstance(value, list):
            score += 3
        elif isinstance(value, dict):
            score = 0
    elif field == "address":
        if isinstance(value, str):
            score += 2
        elif isinstance(value, (bool, int, float, list, dict)):
            score = 0

    return score


def infer_field_map(sample_item: dict[str, Any]) -> dict[str, str]:
    """Infer canonical HA field_map dot-paths from a representative vehicle JSON dict."""
    flattened = _flatten_paths(sample_item)
    field_map: dict[str, str] = {}
    used_paths: set[str] = set()

    # Process more specific fields first to reduce collisions.
    for field in FIELD_ALIASES:
        best_score = 0
        best_path: str | None = None
        for path, value in flattened:
            if path in used_paths and field not in {"speed_mph"}:
                continue
            sc = _score_path_for_field(field, path, value)
            if sc > best_score:
                best_score = sc
                best_path = path
        if best_path is not None and best_score >= 5:
            field_map[field] = best_path
            used_paths.add(best_path)

    return field_map


def detect_auth_mode(request_headers: dict[str, str]) -> str:
    """Detect auth scheme from request headers without ever exposing the token value."""
    for k, v in request_headers.items():
        if k.lower() == "authorization" and str(v).strip().lower().startswith("bearer"):
            return "bearer"
    return "none"


def redact_for_fixture(obj: Any, keep_coords: bool = False) -> Any:
    """Redact secrets (always) and PII (VIN, email, phone, account IDs; coords rounded by default)."""
    return redact_payload(obj, redact_pii=True, round_coords=None if not keep_coords else 5)


def build_endpoint_profile(
    entry: dict[str, Any],
    *,
    profile_name: str | None = None,
    score: int | None = None,
    matched_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Build a ready-to-load HA endpoint_profile.json dict from a ranked capture entry."""
    url = redact_url(str(entry.get("url", "")), redact_pii=True)
    parts = urlsplit(url)
    base_url = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
    vehicles_endpoint = parts.path or "/"
    if parts.query:
        vehicles_endpoint = f"{vehicles_endpoint}?{parts.query}"

    body = entry.get("response_body")
    items_path = infer_items_path(body)
    extracted = extract_by_path(body, items_path)
    sample_item: dict[str, Any] = {}
    sample_count = 0
    if isinstance(extracted, list):
        sample_count = len(extracted)
        for item in extracted:
            if isinstance(item, dict):
                sample_item = item
                break
    elif isinstance(extracted, dict):
        sample_count = 1
        sample_item = extracted

    field_map = infer_field_map(sample_item) if sample_item else {}
    req_headers = entry.get("request_headers") or {}
    auth_mode = detect_auth_mode(req_headers)

    safe_headers: dict[str, str] = {"Accept": "application/json"}
    for k, v in redact_headers(req_headers).items():
        if k.lower() in {"content-type", "accept-language"} and v != REDACTED:
            safe_headers[k] = v

    return {
        "profile_name": profile_name or f"Discovered Profile ({parts.netloc or 'unknown'})",
        "base_url": base_url,
        "vehicles_endpoint": vehicles_endpoint,
        "http_method": str(entry.get("method", "GET")).upper(),
        "auth_mode": auth_mode,
        "token_url": "",
        "client_id": "",
        "headers": safe_headers,
        "items_path": items_path,
        "field_map": field_map,
        "_meta": {
            "generated_by": "tools/har_to_adapter.py",
            "score": score if score is not None else score_endpoint(entry)[0],
            "matched_keywords": matched_keywords if matched_keywords is not None else score_endpoint(entry)[1],
            "sample_vehicle_count": sample_count,
            "note": "No credentials are stored in this profile. Provide tokens via HA config flow or TLIFE_BEARER_TOKEN env var.",
        },
    }


def self_test() -> None:
    """Run built-in unit checks on synthetic HAR and JSONL captures."""
    sample_payload = {
        "data": {
            "vehicles": [
                {
                    "id": "veh-abc",
                    "displayName": "Daily Driver",
                    "vin": "1HGCM82633A004352",
                    "make": "Honda",
                    "model": "CR-V",
                    "year": 2023,
                    "device": {"id": "dev-99", "model": "SD-7000T1", "signalStrength": 85},
                    "location": {
                        "lat": 37.774929,
                        "lon": -122.419416,
                        "accuracy": 4.5,
                        "heading": 180.0,
                        "address": "123 Market St, San Francisco, CA",
                    },
                    "telemetry": {
                        "fuelLevelPercent": 64.5,
                        "batteryVoltage": 12.6,
                        "odometerMiles": 24123.4,
                        "speedMph": 0.0,
                    },
                    "status": {
                        "ignitionOn": False,
                        "isParked": True,
                        "online": True,
                    },
                    "diagnostics": {
                        "checkEngineLight": False,
                        "lowBattery": False,
                        "dtcs": [{"code": "P0420", "description": "Catalyst Efficiency"}],
                    },
                    "alerts": {"disturbance": False, "tow": False},
                    "updatedAt": "2026-12-24T03:00:00Z",
                }
            ]
        },
        "access_token": "MUST_NOT_APPEAR",
    }

    har_entries = [
        {
            "method": "GET",
            "url": "https://static.example.invalid/app.js",
            "status_code": 200,
            "request_headers": {},
            "response_headers": {"Content-Type": "application/javascript"},
            "response_body": None,
        },
        {
            "method": "GET",
            "url": "https://api.example.invalid/v1/syncup/vehicles?token=TOPSECRET",
            "status_code": 200,
            "request_headers": {"Authorization": "Bearer supersecretjwt"},
            "response_headers": {"Content-Type": "application/json"},
            "response_body": sample_payload,
        },
    ]

    ranked = rank_endpoints(har_entries)
    assert ranked[0]["index"] == 1
    assert ranked[0]["score"] > 20

    profile = build_endpoint_profile(
        ranked[0]["entry"],
        score=ranked[0]["score"],
        matched_keywords=ranked[0]["matched_keywords"],
    )
    assert profile["base_url"] == "https://api.example.invalid"
    assert profile["auth_mode"] == "bearer"
    assert profile["items_path"] == "data.vehicles"
    fm = profile["field_map"]
    assert fm["vehicle_id"] == "id"
    assert fm["latitude"] == "location.lat"
    assert fm["longitude"] == "location.lon"
    assert fm["battery_voltage"] == "telemetry.batteryVoltage"
    assert fm["fuel_level_pct"] == "telemetry.fuelLevelPercent"
    assert fm["odometer_miles"] == "telemetry.odometerMiles"
    assert fm["dtcs"] == "diagnostics.dtcs"
    assert "TOPSECRET" not in json.dumps(profile)
    assert "supersecretjwt" not in json.dumps(profile)

    items = extract_by_path(sample_payload, profile["items_path"])
    assert extract_by_path(items[0], fm["battery_voltage"]) == 12.6
    assert extract_by_path(items[0], "diagnostics.dtcs[0].code") == "P0420"

    fixture = redact_for_fixture(sample_payload)
    fixture_str = json.dumps(fixture)
    assert "MUST_NOT_APPEAR" not in fixture_str
    assert "1HGCM82633A004352" not in fixture_str
    assert "123 Market St" not in fixture_str


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyze a .har or JSONL capture and generate a SyncUP DRIVE HA endpoint profile."
    )
    parser.add_argument("input", nargs="?", type=Path, help="Path to .har file, JSONL capture, or JSON response.")
    parser.add_argument("--profile-out", type=Path, default=Path("endpoint_profile.json"))
    parser.add_argument("--fixture-out", type=Path, default=Path("redacted_fixture.json"))
    parser.add_argument("--rank-only", action="store_true", help="Only print ranked candidate endpoints.")
    parser.add_argument("--pick", type=int, default=0, help="Index among ranked endpoints to export (default: 0).")
    parser.add_argument("--top", type=int, default=10, help="Number of ranked endpoints to display.")
    parser.add_argument("--keep-coords", action="store_true", help="Round coordinates lightly (5 decimals) instead of 2 in fixture.")
    parser.add_argument("--profile-name", type=str, default=None, help="Custom name for generated profile.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification checks.")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        print("har_to_adapter self-test passed.")
        return 0

    if not args.input:
        parser.print_help()
        return 1
    if not args.input.exists():
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        return 1

    entries = load_capture(args.input)
    if not entries:
        print("No HTTP entries found in input.", file=sys.stderr)
        return 1

    ranked = rank_endpoints(entries, top_n=args.top)
    print(f"Ranked {len(ranked)} of {len(entries)} captured endpoints:")
    for pos, item in enumerate(ranked):
        entry = item["entry"]
        print(
            f"  [{pos}] score={item['score']:>3d} {entry['status_code']:>3d} "
            f"{entry['method']:<4s} {redact_url(entry['url'])} "
            f"keywords={','.join(item['matched_keywords'][:8])}"
        )

    if args.rank_only:
        return 0

    if args.pick < 0 or args.pick >= len(ranked):
        print(f"Error: --pick {args.pick} out of range (0..{len(ranked) - 1})", file=sys.stderr)
        return 1

    chosen = ranked[args.pick]
    if chosen["score"] <= 0:
        print(
            "Warning: top-ranked endpoint has non-positive score; verify the capture contains vehicle JSON.",
            file=sys.stderr,
        )

    profile = build_endpoint_profile(
        chosen["entry"],
        profile_name=args.profile_name,
        score=chosen["score"],
        matched_keywords=chosen["matched_keywords"],
    )
    fixture = redact_for_fixture(chosen["entry"]["response_body"], keep_coords=args.keep_coords)

    args.profile_out.parent.mkdir(parents=True, exist_ok=True)
    args.profile_out.write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    args.fixture_out.parent.mkdir(parents=True, exist_ok=True)
    args.fixture_out.write_text(json.dumps(fixture, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"\nWrote endpoint profile: {args.profile_out} ({len(profile['field_map'])} mapped fields)")
    print(f"Wrote redacted fixture: {args.fixture_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
