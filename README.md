# SyncUP DRIVE (T-Life) for Home Assistant

Home Assistant custom integration and capture toolkit for **T-Mobile SyncUP DRIVE (SD-7000T1)** inside the **T-Life** app.

## Why Legacy SyncUP Integrations Broke

- **March 2025:** T-Mobile retired the legacy Mojio-backed SyncUP DRIVE platform (`io.moj.mobile.android.motion`, older 6200 / 6500 / SD-7000T devices). Integrations built on Mojio (`mojio-home-assistant`, etc.) no longer work for current units.
- **2026:** The standalone `com.tmobile.drive` app (SD-7000T1, hardware by MUNIC FCC `A6GC4D-4G4USV7`) migrated into **T-Life** (`com.tmobile.tuesdays` / `com.tmobile.pr.mytmobile`).
- **No public API:** T-Mobile does **not** offer a public consumer API or active OpenID Connect discovery endpoint for SyncUP DRIVE in T-Life.
- **Backend since reverse-engineered (from your own session):** the current T-Life backend is `t-life.t-mobile.com` under `syncup/v3/auth/*`, protected by a 1-hour `cnf`-bound id_token plus a **required per-request PoP signature** (`x-authorization`, `ehts`/`edts`) bound to a device RSA key. Home Assistant provisions that key and mints the tokens itself; see [`docs/TLIFE_RECON_FINDINGS.md`](docs/TLIFE_RECON_FINDINGS.md) and [`docs/TLIFE_SELFPROVISION_HANDOFF.md`](docs/TLIFE_SELFPROVISION_HANDOFF.md). These are endpoints observed in a personal capture, not published or guessed.

Because there is no public API, this repository **never fabricates or hardcodes fake T-Mobile URLs** — every endpoint was observed in the owner's own captured session. Setup is a single, self-guided flow: you sign in with your T-Mobile ID and Home Assistant does the rest.

---

## How setup works (self-guided, phone-free)

You enter your **T-Mobile ID (phone number or email) and password**, complete MFA if
T-Mobile asks, and that's it. Under the hood Home Assistant:

1. **Generates its own device keys** — an RSA proof-of-possession key and a
   Diffie-Hellman (MODP group 14) key — locally.
2. **Self-provisions a device-attestation token (DAT)** against
   `brass.account.t-mobile.com` (`dat/v2/initRegistration` + `dat/v2/token`), so the
   DAT is `cnf`-bound to *Home Assistant's own* key. No phone, no Frida — this crypto
   was reverse-engineered and proven live (see
   [`docs/TLIFE_SELFPROVISION_HANDOFF.md`](docs/TLIFE_SELFPROVISION_HANDOFF.md)).
3. **Signs you in** with your T-Mobile ID. If T-Mobile requires verification (SMS code,
   push, or biometric) — it does for most accounts — that step runs in T-Mobile's own
   hardened webview (NokNok/Akamai), which can't execute inside Home Assistant, so the
   flow hands you a sign-in link to finish in a browser and takes back the
   `https://localhost?…` address it lands on (it won't load; just copy the URL from the
   address bar) to exchange — with HA's own DAT — for the key-bound API token. **This
   browser hand-off is still being validated** (see status below).
4. **Mints the 1-hour API id_token** (`id_tokens[0].id_token.direct`, `cnf`-bound) used
   as the SyncUP API `authorization`, and signs a per-request PoP (`x-authorization`).

After setup, **all renewals are headless**: the 1-hour id_token refreshes from the
stored session, and the 8-day DAT re-provisions itself before it lapses. Your
**password is used once and never stored** — only the resulting device keys, DAT, and
rolled session are persisted. The backend host (`t-life.t-mobile.com`) and endpoints
are built in; there is no base URL, token, or endpoint profile to paste.

> **Status / heads-up on the login path.** The DAT self-provisioning
> (`initRegistration` + `dat/v2/token`) and the request-signing crypto are **proven
> live**. The interactive **sign-in** (password → T-Mobile verification → session
> hand-off) is implemented but has **not** completed end-to-end yet — finishing the
> verification outside the app is the open problem. Track the exact proven/unproven
> status and current frontier in **[`docs/KNOWLEDGE_BASE.md`](docs/KNOWLEDGE_BASE.md)**;
> deep specs are in [`docs/TLIFE_RECON_FINDINGS.md`](docs/TLIFE_RECON_FINDINGS.md)
> (backend) and [`docs/TLIFE_SELFPROVISION_HANDOFF.md`](docs/TLIFE_SELFPROVISION_HANDOFF.md)
> (crypto).

---

## Installation

### Option A — HACS (recommended)

1. Open **HACS → Integrations** in Home Assistant.
2. Open the menu (**⋮**) → **Custom repositories**.
3. Add `https://github.com/svnsundar/syncup-drive` as category **Integration**.
4. Install **SyncUP DRIVE (T-Life)** (HACS lists the tagged releases) and restart Home Assistant.
5. Go to **Settings → Devices & Services → Add Integration → SyncUP DRIVE**, enter your T-Mobile ID and password, and complete verification if prompted.

### Option B — Manual

1. Download `syncup_drive.zip` from the latest [GitHub release](https://github.com/svnsundar/syncup-drive/releases).
2. Unzip into `config/custom_components/syncup_drive/` (so `manifest.json` sits at that path).
3. Restart Home Assistant, then add the integration as in step 5 above.

> Each merge to `main` automatically publishes a new tagged release, bumping the patch
> version. For a minor or major release, set `version` in the integration's `manifest.json`
> in your PR (see [`.github/workflows/release.yml`](.github/workflows/release.yml)).

### Re-authentication

Home Assistant keeps the session alive on its own. If it ever can't (for example the
rolled session is invalidated server-side), the entry is marked as needing attention
and a **Re-authenticate** prompt asks for your T-Mobile ID and password again — your
device key is reused, so nothing else needs reconfiguring.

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

New vehicles discovered on a later poll are added dynamically without reloading the integration.

---

## Services

- **`syncup_drive.refresh`**: Trigger an immediate coordinator refresh.

---

## Discovery Toolkit & Guides

All scripts in `tools/` use pure Python 3.12 stdlib (`mitmproxy` is only needed when running live proxy capture):

- **[`docs/API_DISCOVERY.md`](docs/API_DISCOVERY.md)** — Step-by-step guide to capturing your own T-Life session (iOS Proxyman/Charles/mitmproxy, Android HTTP Toolkit/mitmproxy), pinning/WAF notes, and redaction checklist.
- **[`tools/mitm_syncup_capture.py`](tools/mitm_syncup_capture.py)** — `mitmproxy` addon that filters T-Mobile/T-Life/SyncUP/MUNIC traffic and redacts tokens, cookies, API keys, JWTs, and PII before writing JSONL.
- **[`tools/har_to_adapter.py`](tools/har_to_adapter.py)** — Ranks captured `.har` / `.jsonl` endpoints for vehicle telemetry, writes a redacted test fixture, and outputs `endpoint_profile.json` (a discovery/analysis aid).
- **[`tools/sample_endpoint_profile.json`](tools/sample_endpoint_profile.json)** — Clearly marked template profile using `https://api.example.invalid` placeholders.

### Quick Offline Self-Tests

```bash
python3 tools/mitm_syncup_capture.py --self-test
python3 tools/har_to_adapter.py --self-test
```

## License

MIT
