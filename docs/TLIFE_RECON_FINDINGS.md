# T-Life / SyncUP DRIVE Recon Findings (2026-12-26)

Working notes from reverse-engineering sessions. **Static analysis + one old PCAP only** — no
decrypted live capture has been obtained yet. Nothing here contains real tokens, VIN, or GPS.

A full chat transcript of the session that produced these notes is archived (gitignored) at
`captures/sessions/session-2026-12-26-syncup-recon.zip`.

## Artifacts analyzed

| Artifact | Source | Notes |
| :--- | :--- | :--- |
| `PCAPdroid_17_Apr_19_37_27.pcap` (+ `tmobile.json/.csv/.txt`, `rdx.json`) | 2025-04-17 on-device capture | TLS 1.2/1.3, **no session keys** → payloads not decryptable |
| `com.tmobile.drive` 2.0.0 (238765) | Standalone SyncUP DRIVE app, pulled from rooted Moto E (Play build) | Legacy standalone app |
| `com.tmobile.tuesdays` 10.1.2 (112935) | T-Life, pulled from Moto E (Play build) | Installed build |
| `com.tmobile.tuesdays` 12.6.1 (164849) | T-Life, `T-Life_12.6.1_APKPure.xapk` | APKPure mirror (⚠ not guaranteed to byte-match Play) |

## Hosts seen in the 2025 PCAP (by SNI / DNS)

- `syncup-platform.t-mobile.com` — **main SyncUP DRIVE backend** (HTTP/2, behind Apigee API Mgmt). Still live as of 2026-12-26 (returns Apigee `OperationNotFound` 404 to an unauthenticated root GET).
- `prdsupcu0signalrdrive0.service.signalr.net` — Azure **SignalR** push hub for DRIVE (JSON handshake + 15s keepalive observed).
- `account.t-mobile.com`, `brass.account.t-mobile.com` — T-Mobile ID login / token.
- `i.fuelapi.com`, `da0zw1zvl4zsg.cloudfront.net` — vehicle images.
- Rest: Firebase, Instabug, AppCenter, AppDynamics, Google — analytics/telemetry.

## Backend architecture differs between the two apps

- **Standalone `com.tmobile.drive`**: hardcodes `https://syncup-platform.t-mobile.com/`,
  token at `/auth/v1/oauth/token`, SignalR at `v1/signalr/negotiate` → `phonelocation/v1/signalr`.
  Uses the `com.tmo.sync_up_mobile_sdk` Kotlin SDK.
- **T-Life `com.tmobile.tuesdays`**: SyncUP is built on Deutsche Telekom **"tworld"** platform
  (`com.telekom.tworld.*`). `syncup-platform.t-mobile.com` is **not referenced** anywhere in T-Life code.
  The DRIVE API **base host is resolved at runtime** (remote config via `cms.t-mobile.com`) — it is
  **not a hardcoded literal in the APK**, so only a live capture reveals it.

## API surface (from T-Life 12.6.1 DTOs / domain model)

Relative paths/resources observed: `drive/devices/{device-id}`, `drive/devices/{imei}/claim`.
Full data model (DTOs): `DriveDTO`, `LocationsDTO`, `DriveLocationHistoryDTO`, `DriveBatteryStatus`,
`FuelLevel`, `EngineHealthDtcInfoDTO` (check-engine/DTC), `CurrentTripDTO`, `TripTimelineDTO`,
`DeleteTripsDTO`, `DrivingBehaviorEvent`, vehicle onboarding (`VehicleMakeDTO`/`VehicleColorDTO`,
terms/privacy), fuel stations + gas prices, roadside assistance, virtual boundaries (geofences).
This maps cleanly onto the integration's existing entity set.

## Auth model

- Main-API headers (both apps): `Authorization` (bearer) + `x-subscription-key` (Apigee gateway key)
  + `traceparent` (W3C trace).
- **Standalone app**: PoP/RAS/DAT signing (`com.tmobile.popsigning`, `x-authorization`) appears only in
  the **login/token-acquisition** flow, **not** on the SyncUP data calls — so a captured bearer + subkey
  is **replayable** (what the integration's `tlife_api` mode needs).
- **T-Life 12.6.1**: adds **DPoP** references (sender-constrained tokens) absent in 10.1.2.
  **OPEN QUESTION — decides HA feasibility:** do the `drive/...` *data* calls attach a per-request DPoP
  signature, or is DPoP only on the token endpoint? If per-request, a static token can't be replayed
  without extracting the signing key. (Decompile of 12.6.1 is the way to confirm; not yet done.)

## Defenses

- **No certificate pinning** — zero hardcoded `sha256/` pins across all dex in all three apps; okhttp
  `CertificatePinner` class present but unused with real pins. (A pin inside a not-yet-downloaded
  dynamic feature module can't be fully ruled out.)
- **Network Security Config trusts system CAs only** (no `base-config` trust-anchors; `targetSdk` 34).
  → a **user-installed** mitm CA is NOT trusted → on a non-rooted phone the app's API calls fail and it
  won't open. This (not pinning) is the likely cause of "T-Life won't open with mitm running."
- **ThreatMetrix / LexisNexis** device profiling (`libTMXProfiling-RL-*.so`, `sdk.online-metrix.net`)
  + SafetyNet/DeviceCheck/attestation references → a rooted/proxied/emulated or re-signed app may be
  risk-flagged server-side (login rejected or data withheld). Main residual risk once TLS is decrypted.

## The capture deadlock

Decryption needs a **system-trusted CA → needs root**. But:
- Rooted Moto E (LineageOS 10, Magisk, PCAPdroid-mitm installed, `adb root` works) is **too old to run
  current T-Life**.
- Newer phone runs current T-Life but is **not rooted** → user CA untrusted → app won't open under mitm.
- Re-signed/patched APK (apk-mitm, installed at `~/.bun/bin/apk-mitm`) **failed to install** on the new
  phone (2026-12-26) — exact error TBD. Likely causes: signature conflict with the Play build (must
  uninstall first), split APK needs `adb install-multiple` (base + `config.arm64_v8a` + `config.xxhdpi`),
  Play Protect block, or version-downgrade.
- APKPure 12.6.1 bundle is **arm64-only** (libs in `config.arm64_v8a.apk`); x86_64 emulator would need
  ARM translation, and the only installed system image is `android-36.1 google_apis_playstore` (Play
  image = not rootable). `tlife-recon` AVD references an android-33 image that is **missing** on disk.

## Candidate routes (unresolved)

1. **apk-mitm patched build on the unrooted newer phone** — works around root + untrusted-CA (no pinning
   to defeat). Risk: re-sign vs ThreatMetrix/Integrity. *Install currently failing — diagnose first.*
2. **Old rooted phone, older T-Life that it can still run** — authentic signature, best vs attestation;
   viable only if that T-Life logs in + shows the car past the update nag.
3. **Rooted emulator here** — needs a rootable (google_apis, non-Play) system image download + ARM
   translation for the arm64-only app; most likely to be attestation-flagged.
4. **Reconsider `syncup-platform.t-mobile.com` directly** — the standalone app's backend (bearer +
   x-subscription-key, no DPoP on data calls) is still live; if it still serves the account, it may be an
   easier integration target than T-Life's tworld backend.

## ✅ LIVE DECRYPTED CAPTURE — 2026-12-26 (patched T-Life 12.6.1 on Pixel 7 / Android 17)

Patched the APKPure 12.6.1 bundle with a surgical `network_security_config` swap (trust user+system
CAs; no apktool code rebuild — the data drive is exFAT/NTFS and chokes on a `:` in a bundled filename,
and there was no pinning to strip anyway), re-signed all three splits with one key, installed on the
**unrooted** Pixel, trusted the mitmproxy CA as a user cert, and proxied over USB (`adb reverse` +
`settings put global http_proxy 127.0.0.1:8080`). **Login succeeded — ThreatMetrix did not block the
re-signed build.** Decrypted flows saved (with secrets) outside the repo at
`/media/.../tlife-work/cap/flows.mitm` — contains real tokens/VIN/GPS, treat as secret.

### The real backend
- **API host: `t-life.t-mobile.com`** (Akamai-fronted). `syncup-platform.t-mobile.com` is NOT used by
  T-Life. SignalR push host: `prdsupcu0signalrproc0.service.signalr.net`.

### Confirmed DRIVE endpoints (path prefix `syncup/v3/auth/…`)
| Method | Path | Resp |
| :--- | :--- | :--- |
| POST | `syncup/v3/auth/fetch/dashboard` | 200 json |
| GET  | `syncup/v3/auth/fetch/thingsById/{id}` | 200 json |
| GET  | `syncup/v3/auth/fetch/location-history` | 200 json |
| GET  | `syncup/v3/auth/drive/things/{thingId}/trips/{tripId}` | 200 json |
| POST | `syncup/v3/auth/signalr/negotiate` | 200 json |
| POST | `syncup/v3/auth/devices/push/register/device` | 400 (needs valid push token) |

### Auth model (DECISIVE for the integration)
Three JWTs on every data call (no DPoP, despite APK strings):
- `authorization` — RS256 access token, **constant**, **8-day** lifetime (`exp-iat = 691200s`), carries
  a `cnf` claim (sender-constrained to the device key).
- `x-auth-originator` — RS256, constant, 8-day, same shape.
- `x-authorization` — **changes every request**, RS256 PoP JWT with claims `ehts` (hash of signed
  headers) + `edts` (hash of body), **125-second** lifetime. This is T-Mobile's PoP, from
  `com.tmobile.popsigning.PopImpl` / `DatPop` (`buildPopForGet/Post`).

**Server enforces PoP** (empirically, replaying the user's own captured request):
- Full replay (token + stale-but-unexpired PoP) → **200** (PoP is reusable within its 125s window, not
  one-time / no nonce).
- Drop `x-authorization` → **400**. Drop `authorization` → **401**.

### Key provisioning (captured login sequence)
`brass.account.t-mobile.com/dat/v2/initRegistration` (→ `DAT_PK`) → `dat/v2/token` → `ras/v3/token`
(→ `access_token`, `access_token_ttl`, `id_tokens`, `sso_session_id/ttl`). T-Mobile **DAT**
(device-attestation) + **RAS** flow. The PoP signing keypair is stored in
`com.tmobile.asdk.popsigning.sdk_key_pair_encrypted_sp` — an **EncryptedSharedPreferences software RSA
key** (extractable on a rooted device), NOT a hardware-only AndroidKeyStore key.

### Feasibility verdict + architectures for Home Assistant
A captured token alone is insufficient (PoP required, 125s), but the key is software and the whole
provisioning flow is known, so a phone-free integration is plausible:
1. **Self-provision from HA (best):** replicate `dat/v2/initRegistration` with HA's own generated RSA
   keypair → `ras/v3/token` for an 8-day access token → HA mints `ehts`/`edts` PoP per request.
   Open risk: whether `initRegistration` requires a device-attestation blob (SafetyNet/Play Integrity/
   TMX) HA can't forge. Needs testing against the captured sequence.
2. **Extract existing DAT key (fallback):** pull the software keypair from the app's encrypted prefs on
   a rooted device once; HA holds (access_token + key) and mints PoP; re-auth via RAS every ≤8 days.
3. **On-device bridge:** phone mints PoP and pushes to HA webhook (repo's existing `webhook` mode).

### Toolkit gaps confirmed
`tools/mitm_syncup_capture.py` host filter must add `t-life.t-mobile.com` and `*.service.signalr.net`;
`har_to_adapter.py` scoring should recognize the `syncup/v3/auth/*` paths above.

## ✅ SELF-PROVISIONING TEST — 2026-12-26 (the integration is feasible phone-free)

Two decisive experiments against the live backend:

### 1. DAT registration accepts our own key (no attestation)
`POST brass.account.t-mobile.com/dat/v2/initRegistration` is **unauthenticated** (no `authorization`
header) and carries **no attestation blob** (no SafetyNet/Play Integrity/nonce). Request body:
`Device_PK` (raw RSA-2048 modulus, 256 bytes, base64 — assumes e=65537), `Algorithm: "AES-256-CBC"`,
`trans_id`, `iam.client_id` (constant app OAuth client id), `device` (generic, forgeable metadata).
**Replayed from this PC with a freshly generated RSA keypair and fresh UUIDs → HTTP 200, returned a
`DAT_PK`.** So Home Assistant can register its own signing key from scratch.

### 2. The PoP signing formula is fully reproduced
`x-authorization` is an RS256 JWT, header `{typ:JWT, alg:RS256, hash:Base64}`, claims `iat`, `exp`,
`ehts`, `edts`:
- `ehts` = `;`-joined ordered list of field names to sign (ends with `http-method;uri`).
- `edts` = `base64url( SHA256( concatenation of each ehts field's value, in order, NO separator ) )`,
  where `http-method` = uppercase method (`GET`) and `uri` = full request path **including query**.
- Recomputed `edts` from a captured request and it **matched exactly** → we can mint PoP with our key.

### Remaining work for a phone-free `tlife_api` integration
- **Known/done:** host `t-life.t-mobile.com`, `syncup/v3/auth/*` endpoints, 8-day access token, PoP
  construction, device-key registration with our own key.
- **Still to reverse:** `dat/v2/token`'s `Device_Attributes` blob (AES-256-CBC, ~664 chars) that
  finalizes registration — need the `com.tmobile.asdk`/`datsdk` encryption (key from the DAT_PK
  exchange). Confirm whether `dat/v2/token` is even required before `ras/v3/token` issues a token.
- **User-driven (never scripted by Claude):** the T-Mobile ID **password** login at `ras/v3/token`
  (body has `user_id` + `password`), which yields an `sso_session_id`; afterwards `ras/v3/token` with
  `sso_session_id` (no password) returns the 8-day `access_token`. The integration should take a
  user-supplied token / sso_session, or let the user complete login, rather than handling the password.
- Our test keypair lives at `/media/.../tlife-work/ha-dat-key.pem` (local, not in repo).

## Capture hygiene (whichever route)

- Decrypted captures contain **login tokens, VIN, and live GPS** — treat like passwords. Keep under
  `captures/` (gitignored). Redact via `tools/mitm_syncup_capture.py` before sharing.
- `tools/mitm_syncup_capture.py` host filter currently **misses the SignalR host** (`signalr.net`) and
  has no WebSocket handling — fix before capturing so the push channel is recorded.
