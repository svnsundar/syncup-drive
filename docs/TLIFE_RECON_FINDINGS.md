# T-Life / SyncUP DRIVE — Backend, Endpoints & Recon History

> Backend hosts, the live endpoint surface, and the historical recon that got us here.
> For the project overview, status, and open questions start at
> [`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md); for the DAT/PoP crypto see
> [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md). **No secrets here**
> (no tokens, VIN, GPS, session ids) — structure only.
>
> **Last updated:** 2026-12-27.

Everything below was observed in the owner's **own** decrypted capture
(`tlife-work/cap/flows.mitm`, patched T-Life 12.6.1 on an unrooted Pixel 7) and in the
decompiled standalone SyncUP DRIVE SDK. These are **observed** endpoints, not guesses or
published docs.

---

## 1. The real backend

- **API host: `t-life.t-mobile.com`** (Akamai-fronted). The old
  `syncup-platform.t-mobile.com` is **not** used by T-Life.
- **Identity host: `brass.account.t-mobile.com`** (T-Mobile ID: DAT + RAS). The
  interactive sign-in webview lives on `account.t-mobile.com` (`ams/v1/*`, `sap/v2/*`,
  `eui/v1/*`).
- **Push: `prdsupcu0signalrproc0.service.signalr.net`** (Azure SignalR; live
  location/trip channel, reached via `syncup/v3/auth/signalr/negotiate`).
- **No certificate pinning** — a re-signed build logged in fine; okhttp's
  `CertificatePinner` class is present but carries no real pins across all dex.

T-Life is `com.tmobile.tuesdays` 12.6.1 (versionCode 164849). `client_id` is **`TWorld`**;
the integration's `DEFAULT_SCOPE` is verbatim from the T-Life dex. Endpoint literals come
from the SDK's `assets/environment.json` (`Config.PROD.*`). T-Life ships the `asdk` SDK
packed (`assets/obleffycjl.szip`); the standalone drive app bundles the *same* SDK
unpacked, which is how it was all read statically.

---

## 2. SyncUP DRIVE endpoints (prefix `syncup/v3/auth/…` on `t-life.t-mobile.com`)

All carry the id_token trio (`authorization` + `x-auth-originator` = the 1-h id_token,
`x-authorization` = a per-request SyncUP-API PoP). Confirmed 200 in the capture unless
noted.

| Method | Path | Notes |
|---|---|---|
| POST | `syncup/v3/auth/fetch/dashboard` | body `{isSyncupUser, refresh:{hsiRefresh,storeRefresh,syncupRefresh}, storeDistance}`; returns all SyncUP "things". PoP `ehts` ends `…;http-method;body` (no `uri`). |
| GET  | `syncup/v3/auth/fetch/thingsById/{thing-id}` | single thing detail |
| GET  | `syncup/v3/auth/fetch/location-history` | query: `after`, `filter`, `limit`, `thing-id` |
| GET  | `syncup/v3/auth/drive/things/{thing-id}/trips/{trip-id}` | one trip |
| POST | `syncup/v3/auth/signalr/negotiate` | Azure SignalR handshake |
| POST | `syncup/v3/auth/devices/push/register/device` | **400** without a valid FCM/APNS push token; not needed for polling |

**App-identity headers** these calls carry (and that the SyncUP-API PoP signs, in order):
`Syncup-Product, service-transaction-id, activity-id, Accept-Language, app-version,
build-number, device-oem, device-model, device-os, device-os-version, os-language,
timezone, timestamp, channel-id, origin-application-id, application-id, app-name,
x-kyobi-participantkey, interaction-id, x-kyobi-appmode, x-kyobi-deviceid, X-Annotations,
x-api-call, syncup_trace_id, engagement-type, authorization, x-auth-originator,
session-id, token-type-loa` then synthetic `http-method` and (`uri` for GET / `body` for
POST). Note the capitalization drift seen on the wire (`Syncup-Product` vs
`SyncUp-Product`) — the PoP signs the exact bytes sent. **`x-subscription-key` was NOT
present** on these data calls in the capture (contrary to the earlier Apigee assumption).

Data model (DTOs seen in the app): `DriveDTO`, `LocationsDTO`, `DriveLocationHistoryDTO`,
`DriveBatteryStatus`, `FuelLevel`, `EngineHealthDtcInfoDTO`, `CurrentTripDTO`,
`TripTimelineDTO`, `DrivingBehaviorEvent`, geofences, fuel stations, roadside assistance.
`tlife.py` maps the DRIVE subset (`thingType == "DRIVE"`) onto `VehicleState`.

---

## 3. Identity / login endpoints (`brass.account.t-mobile.com`, `account.t-mobile.com`)

See [`KNOWLEDGE_BASE.md` §5](KNOWLEDGE_BASE.md#5-the-login-flow-and-the-wall-the-frontier)
for the full flow and the wall. In brief:

| Method | Path | Role |
|---|---|---|
| POST | `brass …/dat/v2/initRegistration` | DH key registration → `DAT_PK` (unauthenticated) |
| POST | `brass …/dat/v2/token` | → the 8-day DAT (`Device_Details`) |
| POST | `brass …/ras/v3/code` | password first-factor (what the integration uses; 4-header PoP) |
| POST | `brass …/ras/v3/token` | password (what the *app* used, long PoP) **and** the sso → id_token exchange |
| GET/POST | `account.t-mobile.com/ams/v1/{code,token,sdk-form-submit}` | the authorize webview; finishes at `302 → https://localhost?access_token=<JSON>` carrying the verified `sso_session_id`+`user_id` |
| POST | `account.t-mobile.com/{sap/v2/actions, eui/v1/initSession, sendOtp, verifyOtp}` | NokNok FIDO + SMS-OTP 2FA, gated by Akamai `_abck` + `PKC` cookie + a `SIDWeb` token |

---

## 4. Historical recon & dead ends (resolved — kept so they aren't re-tried)

- **Legacy Mojio SyncUP (pre-2025):** `io.moj.mobile.android.motion`, older 6200/6500/
  SD-7000T devices. Retired March 2025. `mojio-home-assistant`-style integrations no
  longer work.
- **Standalone `com.tmobile.drive` app:** base `https://syncup-platform.t-mobile.com/`,
  simple `drive-android-prd` password-grant OAuth → `v1/things…`. **Confirmed dead
  (2026-11-26):** every candidate token URL 404s; the `/drive/…` data gateway still
  answers but the password token service was decommissioned, and the old app shows no car
  location anymore. No live session to capture there. (Its *value* is the **unpacked SDK
  source** — see KB §10.)
- **Why T-Life was hard to capture:** no pinning, but Network Security Config trusts
  system CAs only (targetSdk 34), so a user-installed mitm CA is untrusted → the app
  won't open under mitm on a non-rooted phone. The rooted Moto E is too old to run current
  T-Life. **Resolved** by patching the 12.6.1 split APKs (NSC swap to trust a user CA),
  re-signing, installing on the unrooted Pixel 7, and proxying over USB — login succeeded
  (ThreatMetrix did **not** block the re-signed build).
- **Anti-tamper present (static RE sidesteps all of it):** `libobleffycjl.so` (DEX
  packer, restores method bodies at runtime — smali edits get wiped), `libfrida-detector.so`
  (reports "device posture", does not hard-kill), `libtoolChecker.so` (RootBeer),
  ThreatMetrix (`libTMXProfiling*`, `sdk.online-metrix.net`).
- **DPoP question (2026-12):** earlier builds hinted at DPoP. **Resolved:** the data calls
  use the PoP scheme in KB §4, not DPoP; a captured static token alone can't be replayed
  (PoP required, ~125 s), but the key is software and the whole provisioning flow is
  reproduced, so a phone-free integration is feasible.
- **Fallbacks considered if the API route dies:** a notification-forwarding bridge
  (Tasker/HA Companion → HA), a self-contained 12 V GPS tracker → the user's **Traccar**
  → HA, or full rooted capture. The webhook/notification mode that once shipped was
  **removed** (PR #5); Traccar remains the natural delivery path for any poller.
