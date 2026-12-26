# SyncUP DRIVE (T-Life) for Home Assistant

Home Assistant custom integration and capture toolkit for **T-Mobile SyncUP DRIVE (SD-7000T1)** inside the **T-Life** app.

## Why Legacy SyncUP Integrations Broke

- **March 2025:** T-Mobile retired the legacy Mojio-backed SyncUP DRIVE platform (`io.moj.mobile.android.motion`, older 6200 / 6500 / SD-7000T devices). Integrations built on Mojio (`mojio-home-assistant`, etc.) no longer work for current units.
- **2026:** The standalone `com.tmobile.drive` app (SD-7000T1, hardware by MUNIC FCC `A6GC4D-4G4USV7`) migrated into **T-Life** (`com.tmobile.tuesdays` / `com.tmobile.pr.mytmobile`).
- **No public API:** T-Mobile does **not** offer a public consumer API or active OpenID Connect discovery endpoint for SyncUP DRIVE in T-Life.
- **Backend since reverse-engineered (from your own session):** the current T-Life backend is `t-life.t-mobile.com` under `syncup/v3/auth/*`, protected by an 8-day access token plus a **required per-request PoP signature** (`x-authorization`, `ehts`/`edts`) bound to a device RSA key. The `tlife_pop` auth mode implements this; see [`docs/TLIFE_RECON_FINDINGS.md`](docs/TLIFE_RECON_FINDINGS.md). These are endpoints observed in a personal capture, not published or guessed — you still supply your own token/device key.

Because there is no public API, this repository **never fabricates or hardcodes fake T-Mobile URLs**. Instead, it supports three practical modes so you can run Home Assistant automations right now and plug in live API telemetry once captured from your own account.

---

## Integration Modes

| Mode | Best For | How It Works |
| :--- | :--- | :--- |
| **T-Life API Profile** (`tlife_api`) | Full live polling (GPS, fuel, battery, odometer, DTCs, trips) | Configurable REST endpoint profile (`base_url`, `vehicles_endpoint`, `auth_mode`, headers, JSON dot-path mapping). Generate `endpoint_profile.json` from your own captured session with [`tools/har_to_adapter.py`](tools/har_to_adapter.py). |
| **Webhook / Tasker Bridge** (`webhook`) | Immediate zero-API alerts & external push scripts | Registers a unique HA webhook URL that merges partial or full `VehicleState` JSON payloads and persists state across restarts. Pairs with the included [`tlife_notification_to_syncup.yaml`](blueprints/automation/tlife_notification_to_syncup.yaml) blueprint, Tasker, or [`tools/tlife_bridge.py`](tools/tlife_bridge.py). |
| **Demo** (`demo`) | Testing dashboards & automations immediately | Built-in simulated 2-vehicle dataset with optional simulated movement/telemetry — zero credentials required. |

### Auth modes for `tlife_api`

`none` / `bearer` / `oauth2_refresh` drive the generic configurable client. The
fourth mode, **`tlife_pop`**, targets the real T-Life backend directly:

- Defaults `base_url` to `https://t-life.t-mobile.com/` and the dashboard endpoint
  `syncup/v3/auth/fetch/dashboard`; responses map automatically (no profile needed).
- You supply the **access token** (`authorization`, ~8-day life) and the **device
  private key** (PEM) that token's `cnf` claim is bound to; optionally the
  `x-subscription-key` and `x-auth-originator`. The integration mints the required
  short-lived PoP (`x-authorization`) per request.
- Leaving the key blank generates a fresh one — usable only once a token is
  provisioned for it via the DAT/RAS flow (the T-Mobile ID login stays user-driven).

See [`docs/TLIFE_RECON_FINDINGS.md`](docs/TLIFE_RECON_FINDINGS.md) for the full scheme.

---

## Installation (HACS)

1. Open **HACS → Integrations** in Home Assistant.
2. Open the menu (**⋮**) → **Custom repositories**.
3. Add `https://github.com/svnsundar/syncup-drive` as category **Integration**.
4. Install **SyncUP DRIVE (T-Life)** and restart Home Assistant.
5. Go to **Settings → Devices & Services → Add Integration → SyncUP DRIVE** and choose your mode (`Demo`, `Webhook`, or `T-Life API Profile`).

---

## Entities Created per Vehicle (20 Total)

### Device Tracker (1)
| Entity | Key | Description |
| :--- | :--- | :--- |
| Location | `location` | GPS tracker (`SourceType.GPS`) with `speed_mph`, `heading`, `address`, `location_timestamp`, `vin`, `device_id`, `last_updated` attributes |

### Sensors (12)
| Entity | Key | Unit / Class | Category |
| :--- | :--- | :--- | :--- |
| Fuel Level | `fuel_level` | `%` | Primary |
| Battery Voltage | `battery_voltage` | `V` (`voltage`) | Primary |
| Odometer | `odometer` | `mi` (`distance`, `total_increasing`) | Primary |
| Speed | `speed` | `mph` (`speed`) | Primary |
| Diagnostic Trouble Codes | `dtc_count` | count (attrs: `codes`, `dtcs`) | Primary |
| Last Trip Distance | `last_trip_distance` | `mi` (`distance`, attrs: trip metadata) | Primary |
| Last Trip Duration | `last_trip_duration` | `s` (`duration`) | Primary |
| Last Trip Max Speed | `last_trip_max_speed` | `mph` (`speed`) | Primary |
| Last Trip Average MPG | `last_trip_avg_mpg` | `mpg` | Primary |
| Signal Strength | `signal_strength` | measurement | Diagnostic |
| Last Updated | `last_updated` | ISO timestamp (`timestamp`) | Diagnostic |
| Last Location | `address` | text (attrs: `latitude`, `longitude`, `timestamp`) | Diagnostic |

### Binary Sensors (7)
| Entity | Key | Device Class | Category |
| :--- | :--- | :--- | :--- |
| Ignition | `ignition` | `running` | Primary |
| Parked | `parked` | — | Primary |
| Connected | `online` | `connectivity` | Diagnostic |
| Check Engine Light | `check_engine` | `problem` (attrs: `dtc_count`, `codes`) | Primary |
| Low Battery | `low_battery` | `battery` | Primary |
| Disturbance Alert | `disturbance_alert` | `tamper` | Primary |
| Tow Alert | `tow_alert` | `motion` | Primary |

New vehicles pushed later (for example via webhook or `syncup_drive.update_vehicle_state`) are discovered dynamically without reloading the integration.

---

## Services

- **`syncup_drive.update_vehicle_state`**: Push or merge partial/full telemetry fields (or a nested `payload` dict) into a vehicle from automations, Tasker, or blueprints.
- **`syncup_drive.refresh`**: Trigger an immediate coordinator refresh.

---

## Discovery Toolkit & Guides

All scripts in `tools/` use pure Python 3.12 stdlib (`mitmproxy` is only needed when running live proxy capture):

- **[`docs/API_DISCOVERY.md`](docs/API_DISCOVERY.md)** — Step-by-step guide to capturing your own T-Life session (iOS Proxyman/Charles/mitmproxy, Android HTTP Toolkit/mitmproxy), pinning/WAF notes, and redaction checklist.
- **[`docs/TASKER_BRIDGE.md`](docs/TASKER_BRIDGE.md)** — Immediate zero-API alert bridge using the HA Companion App notification blueprint or Tasker webhooks.
- **[`tools/mitm_syncup_capture.py`](tools/mitm_syncup_capture.py)** — `mitmproxy` addon that filters T-Mobile/T-Life/SyncUP/MUNIC traffic and redacts tokens, cookies, API keys, JWTs, and PII before writing JSONL.
- **[`tools/har_to_adapter.py`](tools/har_to_adapter.py)** — Ranks captured `.har` / `.jsonl` endpoints for vehicle telemetry, writes a redacted test fixture, and outputs `endpoint_profile.json`.
- **[`tools/tlife_bridge.py`](tools/tlife_bridge.py)** — Zero-dependency polling daemon that maps an `endpoint_profile.json` response (using an env-var token, never hardcoded) to HA webhook JSON.
- **[`tools/sample_endpoint_profile.json`](tools/sample_endpoint_profile.json)** — Clearly marked template profile using `https://api.example.invalid` placeholders.

### Quick Offline Self-Tests

```bash
python3 tools/mitm_syncup_capture.py --self-test
python3 tools/har_to_adapter.py --self-test
```

## License

MIT
