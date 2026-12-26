#!/usr/bin/env python3
"""mitmproxy addon for capturing & redacting your own T-Life / SyncUP DRIVE traffic.

Usage with mitmproxy:
    mitmdump -s tools/mitm_syncup_capture.py \
        --set syncup_output=syncup_capture.jsonl \
        --set syncup_redact_pii=true

Usage without mitmproxy (inspection & self-test):
    python3 tools/mitm_syncup_capture.py --summary syncup_capture.jsonl
    python3 tools/mitm_syncup_capture.py --self-test

This script ONLY captures traffic flowing through your own proxy session on your
own device. It redacts Authorization tokens, cookies, passwords, refresh tokens,
API keys, JWTs, and (by default) PII such as VIN, account IDs, emails, phone
numbers, and exact GPS coordinates before writing to disk.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:
    from mitmproxy import ctx, http

    HAS_MITMPROXY = True
except ImportError:  # pragma: no cover - optional dependency
    ctx = None  # type: ignore[assignment]
    http = None  # type: ignore[assignment]
    HAS_MITMPROXY = False

# Substring filter patterns for identifying relevant hosts/paths during user capture.
# These are matching filters only — NOT documented or hardcoded API endpoints.
DEFAULT_HOST_PATTERNS: tuple[str, ...] = (
    "t-mobile",
    "tmobile",
    "t-life",
    "tlife",
    "syncup",
    "munic",
    "munic-obd2",
    "cloud.iot.t-mobile.com",
    "api.t-mobile.com",
    "tmus.net",
    "cloudconnect.io",
    "munic.io",
    # T-Life SyncUP DRIVE push channel (Azure SignalR) + account/token hosts.
    "signalr",
    "service.signalr.net",
    "brass.account.t-mobile.com",
)

SECRET_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-refresh-token",
        "x-id-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-signature",
        "x-amz-security-token",
        "ocp-apim-subscription-key",
    }
)

SECRET_KEY_PATTERN = re.compile(
    r"(^|[_\-.])("
    r"pass(word|wd)?|secret|token|access_token|refresh_token|id_token|"
    r"client_secret|api_?key|apikey|auth(orization)?|cookie|session_?id|"
    r"csrf|xsrf|pin|otp|ssn|private_?key|signature|bearer|credential"
    r")($|[_\-.])",
    re.IGNORECASE,
)

# Normalize camelCase -> snake_case before matching keyword regexes.
CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")

PII_KEY_PATTERN = re.compile(
    r"(^|[_\-.])("
    r"vin|e_?mail|phone|mobile|msisdn|imsi|imei|iccid|sim|esn|"
    r"account_?(id|num(ber)?)|subscriber_?(id|num(ber)?)|customer_?id|"
    r"ban|billing_?account|first_?name|last_?name|full_?name|street|"
    r"address|formatted_?address|postal|zip(_?code)?|license_?plate|plate"
    r")($|[_\-.])",
    re.IGNORECASE,
)

COORD_LAT_PATTERN = re.compile(r"(^|[_\-.])(lat|latitude)($|[_\-.])", re.IGNORECASE)
COORD_LON_PATTERN = re.compile(r"(^|[_\-.])(lon|lng|long|longitude)($|[_\-.])", re.IGNORECASE)

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")

VEHICLE_KEYWORDS: frozenset[str] = frozenset(
    {
        "lat",
        "latitude",
        "lon",
        "lng",
        "longitude",
        "fuel",
        "battery",
        "voltage",
        "odometer",
        "mileage",
        "vin",
        "dtc",
        "dtcs",
        "ignition",
        "vehicle",
        "vehicles",
        "trip",
        "trips",
        "location",
        "syncup",
        "parked",
        "speed",
        "heading",
        "engine",
        "tow",
        "disturbance",
        "mdi",
    }
)

REDACTED = "<REDACTED>"


def _normalize_key(key: str) -> str:
    return CAMEL_SPLIT_RE.sub(r"\1_\2", key).lower()


def matches_target_host(
    host: str,
    path: str = "",
    patterns: Iterable[str] | None = None,
) -> bool:
    """Return True if host or path matches any configured filter pattern."""
    host_l = (host or "").lower()
    path_l = (path or "").lower()
    active_patterns = tuple(p.strip().lower() for p in (patterns or DEFAULT_HOST_PATTERNS) if p.strip())
    return any(p in host_l or p in path_l for p in active_patterns)


def is_secret_key(key: str) -> bool:
    """Return True if a JSON/query key name likely holds a secret or credential."""
    norm = _normalize_key(key)
    return bool(SECRET_KEY_PATTERN.search(norm))


def is_pii_key(key: str) -> bool:
    """Return True if a JSON/query key name likely holds PII."""
    norm = _normalize_key(key)
    return bool(PII_KEY_PATTERN.search(norm))


def _is_lat_or_lon_key(key: str) -> bool:
    norm = _normalize_key(key)
    return bool(COORD_LAT_PATTERN.search(norm) or COORD_LON_PATTERN.search(norm))


def redact_string_secrets(value: str) -> str:
    """Scrub embedded JWTs and Bearer tokens from arbitrary strings."""
    cleaned = BEARER_RE.sub(f"Bearer {REDACTED}", value)
    cleaned = JWT_RE.sub(REDACTED, cleaned)
    return cleaned


def redact_header_value(name: str, value: str) -> str:
    """Redact sensitive HTTP header values while preserving scheme hints (e.g. Bearer)."""
    name_l = name.lower()
    if name_l == "authorization" or name_l == "proxy-authorization":
        parts = value.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in {"bearer", "basic", "token", "digest"}:
            return f"{parts[0]} {REDACTED}"
        return REDACTED
    if name_l in SECRET_HEADER_NAMES or is_secret_key(name_l):
        return REDACTED
    return redact_string_secrets(value)


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with secrets redacted."""
    return {str(k): redact_header_value(str(k), str(v)) for k, v in headers.items()}


def redact_url(url: str, redact_pii: bool = True) -> str:
    """Redact sensitive query parameters from a URL."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    redacted_pairs: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if is_secret_key(k):
            redacted_pairs.append((k, REDACTED))
        elif redact_pii and is_pii_key(k):
            redacted_pairs.append((k, f"REDACTED_{_normalize_key(k).upper()}"))
        else:
            redacted_pairs.append((k, redact_string_secrets(v)))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(redacted_pairs), parts.fragment))


def redact_payload(
    obj: Any,
    redact_pii: bool = True,
    round_coords: int | None = 2,
) -> Any:
    """Recursively redact secrets (always) and PII (when redact_pii=True).

    Preserves JSON structure and value types (e.g. rounded float coordinates,
    string placeholders for redacted VINs) so downstream schema inference works.
    """
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if is_secret_key(key_str):
                result[key_str] = REDACTED
            elif redact_pii and _is_lat_or_lon_key(key_str) and isinstance(v, (int, float)) and not isinstance(v, bool):
                if round_coords is not None:
                    result[key_str] = round(float(v), round_coords)
                else:
                    result[key_str] = 0.0
            elif redact_pii and is_pii_key(key_str) and v is not None:
                if isinstance(v, (dict, list)):
                    result[key_str] = redact_payload(v, redact_pii=redact_pii, round_coords=round_coords)
                else:
                    label = _normalize_key(key_str).upper()
                    result[key_str] = f"REDACTED_{label}"
            else:
                result[key_str] = redact_payload(v, redact_pii=redact_pii, round_coords=round_coords)
        return result
    if isinstance(obj, list):
        return [redact_payload(item, redact_pii=redact_pii, round_coords=round_coords) for item in obj]
    if isinstance(obj, str):
        return redact_string_secrets(obj)
    return obj


def find_vehicle_keys(obj: Any, max_depth: int = 8) -> list[str]:
    """Return sorted unique JSON keys matching vehicle telemetry keywords."""
    found: set[str] = set()

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                norm = _normalize_key(str(k))
                tokens = set(re.split(r"[_\-.]+", norm))
                if tokens & VEHICLE_KEYWORDS or any(kw in norm for kw in ("odometer", "mileage", "battery", "ignition", "syncup", "latitude", "longitude")):
                    found.add(str(k))
                _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:10]:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return sorted(found)


def _try_parse_json(raw_text: str | None) -> Any:
    if not raw_text:
        return None
    stripped = raw_text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def build_capture_record(
    *,
    method: str,
    url: str,
    status_code: int,
    request_headers: Mapping[str, str],
    response_headers: Mapping[str, str],
    request_body: str | None = None,
    response_body: str | None = None,
    redact_pii: bool = True,
    round_coords: int | None = 2,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build a single redacted JSONL capture record."""
    parts = urlsplit(url)
    req_json = _try_parse_json(request_body)
    resp_json = _try_parse_json(response_body)

    safe_req_body: Any = (
        redact_payload(req_json, redact_pii=redact_pii, round_coords=round_coords)
        if req_json is not None
        else (redact_string_secrets(request_body[:2000]) if request_body else None)
    )
    safe_resp_body: Any = (
        redact_payload(resp_json, redact_pii=redact_pii, round_coords=round_coords)
        if resp_json is not None
        else None
    )

    vehicle_keys = find_vehicle_keys(resp_json) if resp_json is not None else []
    return {
        "timestamp": timestamp or datetime.now(UTC).isoformat(),
        "method": method.upper(),
        "host": parts.netloc,
        "path": parts.path,
        "url": redact_url(url, redact_pii=redact_pii),
        "status_code": int(status_code),
        "request_headers": redact_headers(request_headers),
        "response_headers": redact_headers(response_headers),
        "request_body": safe_req_body,
        "response_body": safe_resp_body,
        "vehicle_keys": vehicle_keys,
    }


def summarize_capture(capture_path: Path) -> dict[str, Any]:
    """Compute host counts, status counts, and discovered vehicle keys from JSONL."""
    hosts: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    vehicle_keys: set[str] = set()
    total = 0
    with capture_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            total += 1
            if record.get("host"):
                hosts[str(record["host"])] += 1
            if "status_code" in record:
                statuses[int(record["status_code"])] += 1
            for k in record.get("vehicle_keys") or []:
                vehicle_keys.add(str(k))
    return {
        "total_records": total,
        "hosts": dict(hosts.most_common()),
        "status_codes": dict(sorted(statuses.items())),
        "vehicle_keys": sorted(vehicle_keys),
    }


class SyncUpCaptureAddon:
    """mitmproxy addon that logs redacted T-Life / SyncUP JSON traffic to JSONL."""

    def __init__(self, output_path: str = "syncup_capture.jsonl", redact_pii: bool = True) -> None:
        self.output_path = Path(output_path)
        self.redact_pii = redact_pii
        self.patterns: tuple[str, ...] = DEFAULT_HOST_PATTERNS
        self.hosts_seen: Counter[str] = Counter()
        self.keys_seen: set[str] = set()
        self.records_written = 0

    def load(self, loader: Any) -> None:  # pragma: no cover - mitmproxy hook
        loader.add_option(
            name="syncup_output",
            typespec=str,
            default=str(self.output_path),
            help="Path to write redacted JSONL capture records.",
        )
        loader.add_option(
            name="syncup_redact_pii",
            typespec=bool,
            default=self.redact_pii,
            help="Redact PII (VIN, email, phone, account IDs) and round GPS coords.",
        )
        loader.add_option(
            name="syncup_host_patterns",
            typespec=str,
            default=",".join(DEFAULT_HOST_PATTERNS),
            help="Comma-separated host/path substrings to capture.",
        )

    def configure(self, updates: set[str]) -> None:  # pragma: no cover - mitmproxy hook
        if not HAS_MITMPROXY or ctx is None:
            return
        if "syncup_output" in updates:
            self.output_path = Path(ctx.options.syncup_output)
        if "syncup_redact_pii" in updates:
            self.redact_pii = bool(ctx.options.syncup_redact_pii)
        if "syncup_host_patterns" in updates:
            raw = str(ctx.options.syncup_host_patterns)
            parsed = tuple(p.strip().lower() for p in raw.split(",") if p.strip())
            if parsed:
                self.patterns = parsed

    def response(self, flow: Any) -> None:  # pragma: no cover - mitmproxy hook
        if flow.response is None:
            return
        req = flow.request
        resp = flow.response
        if not matches_target_host(req.pretty_host, req.path, self.patterns):
            return

        content_type = resp.headers.get("content-type", "").lower()
        if "json" not in content_type and "text" not in content_type:
            return

        req_text = req.get_text(strict=False)
        resp_text = resp.get_text(strict=False)
        record = build_capture_record(
            method=req.method,
            url=req.pretty_url,
            status_code=resp.status_code,
            request_headers=dict(req.headers.items(multi=False)),
            response_headers=dict(resp.headers.items(multi=False)),
            request_body=req_text,
            response_body=resp_text,
            redact_pii=self.redact_pii,
        )

        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with self.output_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        self.records_written += 1
        self.hosts_seen[record["host"]] += 1
        new_keys = set(record["vehicle_keys"]) - self.keys_seen
        self.keys_seen.update(record["vehicle_keys"])

        summary = (
            f"[syncup-capture] #{self.records_written} "
            f"{record['status_code']} {record['method']} {record['host']}{record['path']}"
        )
        if record["vehicle_keys"]:
            summary += f" | vehicle_keys={','.join(record['vehicle_keys'][:8])}"
        if new_keys:
            summary += f" | NEW={','.join(sorted(new_keys)[:6])}"
        print(summary, flush=True)

    def done(self) -> None:  # pragma: no cover - mitmproxy hook
        print(
            f"[syncup-capture] Stopped. Wrote {self.records_written} redacted records "
            f"to {self.output_path}. Hosts: {dict(self.hosts_seen.most_common())}. "
            f"Vehicle keys: {sorted(self.keys_seen)}",
            flush=True,
        )


if HAS_MITMPROXY:  # pragma: no cover - only active inside mitmproxy
    addons = [SyncUpCaptureAddon()]


def self_test() -> None:
    """Run built-in verification checks without requiring mitmproxy."""
    assert matches_target_host("api.t-mobile.example", "/syncup/v1/vehicles")
    assert matches_target_host("app.example.invalid", "/tlife/locate")
    assert not matches_target_host("cdn.unrelated.example", "/static/logo.png")

    rec = build_capture_record(
        method="GET",
        url="https://api.example.invalid/v1/vehicles?access_token=SECRET123&vin=1HGCM82633A004352",
        status_code=200,
        request_headers={
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234",
            "Cookie": "session=abc123",
            "X-Api-Key": "supersecretkey",
            "Accept": "application/json",
        },
        response_headers={"Set-Cookie": "sid=xyz", "Content-Type": "application/json"},
        response_body=json.dumps(
            {
                "refreshToken": "rt_secret",
                "vehicles": [
                    {
                        "id": "veh-1",
                        "vin": "1HGCM82633A004352",
                        "email": "driver@example.invalid",
                        "location": {"lat": 37.774929, "lon": -122.419416},
                        "batteryVoltage": 12.6,
                        "odometerMiles": 42100.5,
                    }
                ],
            }
        ),
        redact_pii=True,
    )
    serialized = json.dumps(rec)
    for forbidden in ("SECRET123", "eyJhbGci", "abc123", "supersecretkey", "sid=xyz", "rt_secret", "1HGCM82633A004352", "driver@example.invalid", "37.774929"):
        assert forbidden not in serialized, f"Secret/PII leaked: {forbidden}"
    assert rec["request_headers"]["Authorization"] == f"Bearer {REDACTED}"
    assert rec["response_body"]["vehicles"][0]["location"]["lat"] == 37.77
    assert "batteryVoltage" in rec["vehicle_keys"]
    assert "odometerMiles" in rec["vehicle_keys"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect SyncUP capture JSONL files or run self-test (load via mitmdump -s to capture)."
    )
    parser.add_argument("--summary", type=Path, help="Summarize an existing JSONL capture file.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in redaction & matching checks.")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        print("mitm_syncup_capture self-test passed.")
        return 0
    if args.summary:
        if not args.summary.exists():
            print(f"Error: file not found: {args.summary}", file=sys.stderr)
            return 1
        print(json.dumps(summarize_capture(args.summary), indent=2))
        return 0

    parser.print_help()
    if not HAS_MITMPROXY:
        print(
            "\nNote: mitmproxy is not installed in this Python environment. "
            "Install it with `pip install mitmproxy` to capture live traffic.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
