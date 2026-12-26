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

## Installation

### Option A — HACS (recommended)

1. Open **HACS → Integrations** in Home Assistant.
2. Open the menu (**⋮**) → **Custom repositories**.
3. Add `https://github.com/svnsundar/syncup-drive` as category **Integration**.
4. Install **SyncUP DRIVE (T-Life)** (HACS lists the tagged releases) and restart Home Assistant.
5. Go to **Settings → Devices & Services → Add Integration → SyncUP DRIVE** and choose your mode (`Demo`, `Webhook`, or `T-Life API Profile`).

### Option B — Manual

1. Download `syncup_drive.zip` from the latest [GitHub release](https://github.com/svnsundar/syncup-drive/releases).
2. Unzip into `config/custom_components/syncup_drive/` (so `manifest.json` sits at that path).
3. Restart Home Assistant, then add the integration as in step 5 above.

> Each merge to `main` automatically publishes a new tagged release, bumping the patch
> version. For a minor or major release, set `version` in the integration's `manifest.json`
> in your PR (see [`.github/workflows/release.yml`](.github/workflows/release.yml)).

### Try it with zero setup

Pick **Demo** mode first — it creates two simulated vehicles with moving telemetry and
no credentials, so you can build dashboards/automations immediately. Switch to
**T-Life API Profile** once you have your credentials (below).

---

## Connecting to your real vehicle (T-Life API Profile → `tlife_pop`)

The live backend requires an **access token** plus a **device key** that signs every
request (see [Auth modes](#auth-modes-for-tlife_api) and `docs/TLIFE_RECON_FINDINGS.md`).
You supply these from your **own** captured session:

1. Capture a decrypted T-Life session on your own phone/account — follow
   [`docs/API_DISCOVERY.md`](docs/API_DISCOVERY.md) (mitmproxy/PCAPdroid; the capture
   filter already targets the right hosts). Exercise the SyncUP DRIVE vehicle so the
   `t-life.t-mobile.com/syncup/v3/auth/*` calls appear.
2. From a request to `t-life.t-mobile.com`, copy:
   - the **`authorization`** header value → **access token** (valid ~8 days), and
   - the **`x-subscription-key`** header → subscription key (optional but recommended).
3. Extract the **device PoP private key** that token is bound to. On a rooted device
   it lives in the SyncUP SDK's `com.tmobile.asdk.popsigning.sdk_key_pair_encrypted_sp`
   encrypted preferences; export it as PKCS#8 PEM. (This key is why the token alone
   isn't enough — HA re-signs each request with it.)
4. Add the integration → **T-Life API Profile** → auth mode **`tlife_pop`**, and paste
   the access token, subscription key, and the device key PEM. Leave `base_url` as the
   default (`https://t-life.t-mobile.com/`).

When the ~8-day token lapses, Home Assistant marks the entry as needing attention and
opens a **Re-authenticate** prompt — just paste a fresh token (optionally an
`sso_session`) without reconfiguring anything else.

> **About fully native in-app login (T-Mobile ID + MFA):** this is **not** built in,
> and can't be from the current reverse-engineering. Two protocol pieces are not
> reproduced: `dat/v2/token`'s AES-encrypted `Device_Attributes` blob (needed to mint
> an API token bound to a key *Home Assistant* generated), and T-Mobile's native
> NokNok MFA/ID-verification webview (`display=sdk`, `redirect_uri=https://localhost`),
> which a browser-based flow can't complete or intercept. Until those are solved, the
> supported path is the captured-session flow above. The `sso_session` re-auth call is
> implemented (`tlife_auth.refresh_via_sso`) but, per the capture, returns a
> wrong-audience token, so it is not wired in as the API token.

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
