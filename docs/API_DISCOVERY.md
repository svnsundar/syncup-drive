# API Discovery Guide (T-Life / SyncUP DRIVE)

> **Important:** As of late 2026, T-Mobile does **not** publish a public consumer API or active OpenID Connect discovery document for **SyncUP DRIVE (SD-7000T1)** inside the **T-Life** app. This repository intentionally ships **zero hardcoded or guessed T-Mobile API URLs**.

This guide walks you through capturing **your own** T-Life app session on **your own** phone and account, automatically redacting secrets, and generating an `endpoint_profile.json` that plugs directly into Home Assistant (`tlife_api` mode) or the standalone [`tools/tlife_bridge.py`](../tools/tlife_bridge.py) CLI.

---

## Background & What Is Publicly Known

- **Legacy Mojio shutdown (March 2025):** Older SyncUP DRIVE adapters (6200, 6500, SD-7000T) using Mojio (`io.moj.mobile.android.motion`) were retired. Legacy integrations such as `mojio-home-assistant` no longer work for current units.
- **T-Life consolidation (2026):** Standalone `com.tmobile.drive` (SD-7000T1) migrated into T-Life (`com.tmobile.tuesdays` / `com.tmobile.pr.mytmobile`, iOS app IDs `1111876388` / `1576574297`).
- **Hardware & backend separation:**
  - SyncUP DRIVE (`SD-7000T1`, FCC `A6GC4D-4G4USV7`) is manufactured by **MUNIC / Mobile Devices Ingenierie** (`OBDV7+4G CAT4 US`). MUNIC's B2B CloudConnect SDK uses REST v3 endpoints and base64-encoded `MDI_*` telemetry fields; T-Mobile operates a carrier-wrapped tenant rather than consumer Munic logins.
  - SyncUP TRACKER and SyncUP KIDS live inside the same T-Life shell but use different hardware and data retention policies — do not assume their API routes match SyncUP DRIVE.
- **Gateway & security stack:** T-Mobile properties sit behind **Apigee API Management**, **Imperva**, and **Akamai** WAFs. `account.t-mobile.com` also enforces anti-bot fingerprinting, making headless browser scraping fragile.
- **Unverified historical references (do NOT hardcode as defaults):**
  - `tmobile/passport-tmobileid` (2014–2015) documented `auth.tmus.net` / `token.tmus.net` for partner-issued credentials; it is **unverified** whether those endpoints apply to modern T-Life sessions.
  - Passive DNS history previously listed `munic-obd2.cloud.iot.t-mobile.com` behind Imperva WAF; paths, auth, and current liveness are **unverified**.

Because of these unknowns, inspecting your own live session is the only reliable way to verify exact URLs, headers, and JSON shapes for your account.

---

## Step 1: Capture Your Own T-Life Session

Only capture traffic on devices and accounts you own. Keep captures local and never commit `.har`, `.jsonl`, or `endpoint_profile.json` files (they are already listed in `.gitignore`).

### Option A: `mitmproxy` + `tools/mitm_syncup_capture.py` (Recommended for automatic redaction)

1. Install mitmproxy on your computer:
   ```bash
   pip install mitmproxy
   ```
2. Start `mitmdump` with the included redacting addon:
   ```bash
   mitmdump -s tools/mitm_syncup_capture.py \
     --set syncup_output=syncup_capture.jsonl \
     --set syncup_redact_pii=true
   ```
   The addon passively filters hosts/paths matching keywords such as `t-mobile`, `tmobile`, `t-life`, `tlife`, `syncup`, `munic`, `munic-obd2`, `cloud.iot.t-mobile.com`, `api.t-mobile.com`, `tmus.net`, `cloudconnect.io`, and `munic.io`, and redacts `Authorization`, `Cookie`, `Set-Cookie`, API keys, JWTs, refresh tokens, VINs, emails, phone numbers, and exact GPS coordinates (rounded to 2 decimals by default) **before** writing to disk.
   It also highlights discovered vehicle telemetry keys (including `battery`, `voltage`, `odometer`, `fuel`, `ignition`, `dtc`, `lat`/`lon`, and MUNIC `MDI_*` fields).
3. Point your phone's Wi-Fi HTTP proxy to your computer's LAN IP (default port `8080`).
4. On your phone, browse to `http://mitm.it` and install + trust the mitmproxy root CA certificate.
5. Open **T-Life**, navigate to your **SyncUP DRIVE** vehicle card, pull to refresh, open recent trip history and vehicle health/diagnostics.
6. Stop `mitmdump` with `Ctrl+C`. A summary of discovered hosts and vehicle keys is printed automatically.

To inspect an existing JSONL capture later without mitmproxy:
```bash
python3 tools/mitm_syncup_capture.py --summary syncup_capture.jsonl
```

### Option B: iOS (Proxyman or Charles Proxy)

1. Install **Proxyman** (macOS/iOS) or **Charles Proxy**.
2. Install and enable full trust for the proxy's root CA under **Settings → General → About → Certificate Trust Settings**.
3. Enable SSL Proxying for T-Mobile / T-Life / SyncUP domains observed in the request list.
4. Refresh the SyncUP DRIVE screen in T-Life.
5. Export the filtered session as a **`.har`** file (e.g. `tlife_session.har`).

### Option C: Android (HTTP Toolkit or mitmproxy)

1. Install **HTTP Toolkit** (desktop + Android companion) or configure **mitmproxy** via Wi-Fi proxy.
2. Refresh the SyncUP DRIVE screen in T-Life.
3. Export matching requests as a **`.har`** file (e.g. `tlife_session.har`).

---

## Honest Notes About Certificate Pinning & WAF

- **TLS / certificate pinning:** Publicly, certificate pinning status on current T-Life SyncUP routes is **unverified**, and carrier/banking apps commonly pin certificates on production builds (Android Network Security Config / iOS `URLSession` pinning). If T-Life fails to load with a proxy enabled:
  - Do **not** disable OS security on a daily-driver phone holding sensitive banking/MFA apps.
  - Check whether your account's SyncUP DRIVE status is viewable through a browser session where standard DevTools → Network → **Save all as HAR with content** works without modifying the mobile app.
  - Remember that T-Mobile WAFs (**Imperva / Akamai**) and short-lived OAuth tokens may still block automated direct polling from Home Assistant even after you identify an endpoint.
- **No-API fallback:** If pinning or WAF blocks direct API polling, use the immediate zero-API path documented in [`docs/TASKER_BRIDGE.md`](TASKER_BRIDGE.md) (HA Companion App notifications / Tasker → `syncup_drive` webhook or service).

---

## Step 2: Generate `endpoint_profile.json` and a Redacted Fixture

Run [`tools/har_to_adapter.py`](../tools/har_to_adapter.py) (pure Python 3.12 stdlib — zero extra dependencies) on your `.har` or `.jsonl` file:

```bash
# Preview the highest-scoring vehicle telemetry endpoints first
python3 tools/har_to_adapter.py syncup_capture.jsonl --rank-only

# Export endpoint #0 (highest score) to endpoint_profile.json + redacted_fixture.json
python3 tools/har_to_adapter.py syncup_capture.jsonl \
  --pick 0 \
  --profile-out endpoint_profile.json \
  --fixture-out redacted_fixture.json
```

What `har_to_adapter.py` does:
- Scores and ranks endpoints using telemetry keywords (`lat`/`latitude`, `lon`/`longitude`, `fuel`, `battery`, `voltage`, `odometer`, `mileage`, `vin`, `dtc`, `ignition`, `vehicle`, `trip`, `location`, `syncup`, `mdi`).
- Detects `items_path` (root array, `vehicles`, `data.vehicles`, etc.).
- Infers dot/index JSON-path mappings (never uses `eval`) for the HA integration's `field_map` schema (`vehicle_id`, `name`, `vin`, `make`, `model`, `year`, `device_id`, `device_model`, `latitude`, `longitude`, `accuracy`, `speed_mph`, `heading`, `address`, `fuel_level_pct`, `battery_voltage`, `odometer_miles`, `ignition_on`, `is_parked`, `is_online`, `check_engine_on`, `low_battery`, `disturbance_alert`, `tow_alert`, `dtcs`, `signal_strength`, `last_updated`).
- Detects `auth_mode` (`bearer` vs `none`) without copying any token into `endpoint_profile.json`.
- Writes a redacted `redacted_fixture.json` safe for offline testing.

> **Tip:** If your response contains base64-encoded MUNIC `MDI_*` fields inside a nested object, verify those keys in `redacted_fixture.json` and note whether decoding is needed before mapping.

---

## Step 3: Plug Into Home Assistant or the Standalone Bridge

### Method A: Directly in Home Assistant (`tlife_api` mode)

1. Copy the generated `endpoint_profile.json` into your HA config directory (for example `/config/syncup_drive/endpoint_profile.json`), or paste its contents when configuring the integration.
2. In Home Assistant: **Settings → Devices & Services → Add Integration → SyncUP DRIVE**.
3. Choose **T-Life API Profile** (`tlife_api`).
4. Enter `base_url`, `vehicles_endpoint`, `auth_mode`, your session token (or OAuth2 refresh settings if you have a valid refresh flow), and the profile JSON or file path.

### Method B: Standalone Bridge (`tools/tlife_bridge.py`)

If you prefer polling outside Home Assistant (for example in a cron job, systemd unit, or sidecar container) and pushing normalized updates into HA's `webhook` mode:

```bash
# 1. Test mapping offline with your redacted fixture first
python3 tools/tlife_bridge.py \
  --profile endpoint_profile.json \
  --fixture redacted_fixture.json \
  --once \
  --dry-run

# 2. Run live using environment variables (never hardcode secrets!)
export TLIFE_BEARER_TOKEN="<your_token>"
export HA_WEBHOOK_URL="https://homeassistant.local/api/webhook/<your_webhook_id>"
# Optional if you set a webhook secret in HA:
export HA_WEBHOOK_SECRET="<your_webhook_secret>"

python3 tools/tlife_bridge.py --profile endpoint_profile.json --interval 60 --verbose
```

---

## Security Best Practices Before Sharing Captures

If you want to share an anonymized response schema in a GitHub issue or PR to help improve support:

- [ ] **Remove** all `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-Api-Key` headers.
- [ ] **Remove** `access_token`, `refresh_token`, `id_token`, `client_secret`, session IDs, and CSRF tokens from URLs and bodies.
- [ ] **Redact** your `vin`, `imei`, `iccid`, `msisdn`/phone number, `email`, account/billing IDs, and street address.
- [ ] **Round or zero out** GPS coordinates (`latitude` / `longitude`) so your home address is not exposed.
- [ ] **Revoke/rotate** your proxy CA certificate on your phone once you finish capturing.
- [ ] Use `redacted_fixture.json` produced by `har_to_adapter.py` and visually inspect it before posting anywhere.
