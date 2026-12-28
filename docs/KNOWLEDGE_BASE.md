# SyncUP DRIVE (T-Life) — Project Knowledge Base

> **Read this first.** This is the single, authoritative, pick-up-cold record for the
> project. It supersedes the three overlapping notes that earlier sessions each wrote
> separately (`AGENT_MEMORY.md`, `PROJECT_MEMORY.md`, `TLIFE_KNOWLEDGE_BASE.md`, now
> removed). Deep specs live in two companion docs this one links to:
> [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md) (backend hosts, endpoints, call
> shapes) and [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md) (the
> DAT + PoP crypto spec).
>
> **Last updated:** 2026-12-28.
>
> **Secrets hygiene (hard rule).** This file is committed and pushed to GitHub. It
> contains **no** secrets — no tokens, DATs, `sso_session_id`/`user_id`, device UIDs,
> real IMEI, VINs, or GPS, and never the raw `flows.mitm`. Describe protocol *structure*
> and local *file paths* only; never credential *values*. Treat `flows.mitm` like a
> password.

---

## 1. What this is & the goal

A Home Assistant custom integration (`custom_components/syncup_drive/`) plus a capture
toolkit for the **T-Mobile SyncUP DRIVE** OBD vehicle tracker (**SD-7000T1**, MUNIC
hardware, FCC `A6GC4D-4G4USV7`), which now lives inside the **T-Life** app
(`com.tmobile.tuesdays`). T-Mobile retired the old Mojio-backed SyncUP API in **March
2025** and offers **no public consumer API**, so everything here is reverse-engineered
interop against the **owner's own** account and device.

**Goal:** poll the owner's own vehicle (location + telemetry) into Home Assistant with
**no phone in the loop** after a one-time sign-in. The user keeps the dongle for its
in-car WiFi, trip notifications, and roadside assistance; HA only needs location (and
nice-to-have telemetry) for automations. The user already runs **Traccar**, a natural
delivery path for any poller if the direct integration proves impractical.

---

## 2. Current status (the honest one line)

The **headless crypto is solved and proven live** (HA self-provisions its own device
key, mints an 8-day DAT, and the server accepts HA's `ras/v3/token` id_token-mint
request format). **Decisive test #1 now PASSED (2026-12-26):** a phone-captured, still
**pristine** (unconsumed) verified `sso_session_id` + `user_id` successfully minted a
1-hour `cnf`-bound id_token against HA's **own** freshly self-provisioned DAT — twice,
back-to-back. So the server does **not** bind the sso to the originating device's DAT:
cross-device mint works, and the phone-free design is confirmed. See
[§9](#9-proven--unproven--open-questions) #1 for the exact method and the one hard
constraint (the sso must reach HA **before** the app rolls it). **What remains is the
*login UX*, not the crypto:** obtaining that fresh session still took the instrumented
patched app + a capture proxy (and blocking the app's own sso-mint). See
[§5](#5-the-login-flow-and-the-wall-the-frontier) — that is now the only frontier.

What is **proven live**, what is **not**, and the decisive open questions are in
[§9](#9-proven--unproven--open-questions). Do not re-derive anything in §4/§6; those are
proven and implemented.

---

## 3. Repo & branch state (precise, as of 2026-12-27)

- **Released:** `main` is at **v0.2.7** (`fe4bd35`); the repo auto-cuts a tagged release
  with a HACS-installable `syncup_drive.zip` on every merge to `main` (see
  [`.github/workflows/release.yml`](../.github/workflows/release.yml)).
- **Local checkout lag:** the working branch's `manifest.json` still reads **0.2.6**
  because the branch predates the `main` merge that released 0.2.7. That is expected;
  the release workflow owns the version on `main`.
- **Working branch `fix/encode-signin-url`** carries these commits **ahead of `main`
  (unmerged; not all pushed):**
  - `e727055` — route the password login to **`ras/v3/code`**, not `ras/v3/token`
    (see the endpoint discrepancy in [§5](#5-the-login-flow-and-the-wall-the-frontier)).
  - `9385b6b` — add [`tools/mint_id_token_probe.py`](../tools/mint_id_token_probe.py),
    an isolated `ras/v3/token` mint probe.
  - a follow-up adding the probe's `--generate-keys` / `--session-file` flags (these are
    what the live mint probe in §9 actually ran with).
  - this documentation consolidation (single KB + `AGENTS.md`/`CLAUDE.md`), 2026-12-27.
- **Merged PR history (all to `main`):**

  | PR | What |
  |---|---|
  | #1 | Recon: reversed backend + native auth/data integration |
  | #2 | Token-expiry reauth, release automation, CI, install docs |
  | #3 | **Phone-free DAT self-provisioning** (asdk crypto reversed; DAT proven live) |
  | #4 | CI: release on every merge to `main` |
  | #5 | **Single self-guided setup**; removed the demo + webhook push modes |
  | #6 | Surface T-Mobile sign-in rejections in the log; silence FFDH warnings |
  | #7 | Fix `ras/v3/token` 401: send the **snake_case** `device` schema |
  | #8 | Fix brass DatPop `edts`: **hex, not base64url** |
  | #9 | **Browser-assisted login**: paste the `localhost` redirect to finish sign-in |
  | #10 | Percent-encode spaces in the browser sign-in URL |

- **Stray file:** `.fuse_hidden0005f8ea00000002` in the repo root is a FUSE artifact (a
  deleted ZIP still held open by another process on this exFAT mount), not project work;
  safe to delete once the holding process closes. It is untracked and gitignored-adjacent.

---

## 4. The auth model (solved & proven)

Full crypto spec: [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md).
Backend hosts/endpoints: [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md).

**Token hierarchy** (decoded from the owner's capture):

| Token | aud | TTL | cnf-bound | Role |
|---|---|---|---|---|
| **DAT** (`Device_Details` JWT) | TWorldDAT | **8 days** | yes (RSA) | device credential; `token_type=dat`. HA self-provisions it. |
| **id_token** (`id_tokens[0]["id_token.direct"]`) | TWorld | **1 hour** | yes (RSA) | **the SyncUP API `authorization` credential** |
| `access_token` | TWorld | 1 hour | **no** | brass profile calls only — **not** the API credential |
| `sso_session_id` | — | ~1 h, **rolls every refresh** | — | session handle |

**Every SyncUP API request** carries `authorization` = the 1-hour id_token,
`x-auth-originator` = same, and `x-authorization` = a per-request **PoP** JWT.
(`x-subscription-key` was **not** seen on these calls in the capture — see RECON.)

**Two different PoP signatures — do not confuse them** (this cost the longest bug):

| | **SyncUP-API PoP** ([`pop.py`](../custom_components/syncup_drive/pop.py) `PopSigner`) | **brass DatPop** ([`tlife_auth.py`](../custom_components/syncup_drive/tlife_auth.py) `build_dat_pop`) |
|---|---|---|
| JWT header | `{typ, alg, hash:"Base64"}` | `{typ, alg}` — **no `hash`** |
| `edts` encoding | **base64url**(sha256(…)) | **hex**(sha256(…)) |
| used on | the `t-life.t-mobile.com/syncup/v3/auth/*` data calls, and brass calls that carry a `hash` header (configService, ivs, nas) | the `brass …/ras/*` and `…/dat/*` calls |

`edts` = digest of the concatenation of each `ehts` field's value, in `ehts` order, no
separator. The SyncUP-API PoP appends synthetic `http-method` and `uri` (and `body` for
POST). Validated byte-for-byte against the capture.

**DAT self-provisioning (phone-free, proven live repeatedly):** generate an RSA PoP key
+ a MODP group-14 DH key locally → `dat/v2/initRegistration` (sends the DH `Device_PK`) →
derive AES-256-CBC key/iv from the DH shared secret → `Device_Attributes` =
AES(PoP-public-PEM) → `dat/v2/token` returns the 8-day DAT, `cnf`-bound to HA's RSA key.
The DAT endpoints are **unauthenticated** (no bearer, no attestation blob). A
freshly self-provisioned DAT **does** authorize the `ras` calls.

---

## 5. The login flow and the wall (the frontier)

This is where the project is stuck, and where earlier notes were over-optimistic. State
it exactly, because two independent observations disagree and **both are real**.

> **Update 2026-12-26:** the *downstream* half of this wall is gone — a session captured
> at the `sdk-form-submit` 302 (§5a) mints a live id_token against HA's own DAT (§9 #1).
> What is still unsolved is completing the 2FA and obtaining that session **without** the
> instrumented patched app. The confirmed capture used the patched app + a `mitmdump`
> proxy and had to **block the app's own sso-mint** so the captured sso was not rolled
> first; the human still did the password + SMS-OTP in the app's webview.

### 5a. What the real app did (capture `flows.mitm`, ground truth)
Password first-factor → `POST ras/v3/token` (with the **long app-shell DatPop**) → 200
+ `web_view_url` (`account.t-mobile.com/ams/v1/token`) + `actions:[validate_2nd_factor]`
with methods `fpt, push_bio, push_bio_1fa, push_bio_1fa_2fa, doc, sms_temp_pin`. The 2FA
was then completed **inside the app's own webview** — `sap/v2/actions` (NokNok FIDO) and
the SMS path `eui/v1/initSession → sendOtp → verifyOtp` (OTP RSA-encrypted), all riding
on an **Akamai `_abck` + `PKC` cookie + `SIDWeb` OAuth** browser session — ending at
`POST ams/v1/sdk-form-submit → 302 → https://localhost?access_token=<URL-encoded JSON>`.
That JSON carries a **verified `sso_session_id` + `user_id`**. A final
`POST ras/v3/token` (sso, long DatPop) → **200 + `id_tokens[0]["id_token.direct"]`**.

### 5b. What the integration/probe does (pure Python)
Password first-factor → `POST ras/v3/code` (with the SDK **4-header** PoP:
`content-type;accept-language;x-device-id;authorization;body`, hex `edts`) → 200 +
`web_view_url` (`…/ams/v1/code`) + pending `sso_session_id` + the registered device
listed active. Methods offered to HA's synthetic-device session were only the
device-bound `fpt`/`push_bio` variants (no `sms_temp_pin`). Posting the **password** to
`ras/v3/token` with the 4-header PoP → **401 "Unauthorized client"**.

### 5c. The unreconciled discrepancy (keep both; do not assert one as the whole truth)
- The real app sends the password to **`ras/v3/token`** with the **long** DatPop and
  reaches `validate_2nd_factor`.
- The probe reaches the same place via **`ras/v3/code`** with the **4-header** PoP, and
  gets 401 if it instead posts the password to `ras/v3/token` with the 4-header PoP.
- So the endpoint and the PoP field-set are **coupled**, and it is not settled whether
  HA *must* use `ras/v3/code` or whether `ras/v3/token` + the long DatPop would also work
  from HA. The integration currently uses `ras/v3/code` (branch commit `e727055`, not in
  `main`). The id_token-mint (`async_mint_id_token`) uses the **long** DatPop, matching
  the capture's sso exchange.

### 5d. Why no Home-Assistant-side login has completed
- A **header-only signed GET** of the authorize `web_view_url` bounces (Akamai, no
  `_abck` sensor cookie).
- A **real, already-signed-in browser** opening that URL **also bounced** with
  `…/signin/v2/?error={…"wires crossed"…}` when the user tested it. The authorize URL
  appears bound to the app-webview's Akamai/`PKC`/`SIDWeb` session (and `iamSessionId`
  is short-lived, single-use), so a cold browser is rejected. **This means the shipped
  "browser-assisted paste" design (PR #9) has never worked in practice.**
- The second factor offered to HA's own device session is device biometric/push, bound
  to the user's **pre-existing** registered device key (their phone), which HA cannot
  sign — so HA cannot satisfy `push_bio` itself.
- The SMS REST path (`eui/v1/*`) is clean HTTP but rides on the same Akamai/`SIDWeb`/
  `PKC` browser session, impractical to bootstrap in pure Python.

---

## 6. Headless refresh chain (after a valid session is seeded)

Everything here is implemented and the request formats are server-accepted; the only
missing input is a **fresh verified `sso_session_id` + `user_id`** (see §9).

1. **DAT self-provision / renewal** — §4 flow. Proven replayable; renews itself ~12 h
   before the 8-day expiry. No phone. (`auth.py` → `_async_refresh_tlife_pop`.)
2. **id_token mint** — `POST ras/v3/token` with the sso body (snake_case `device` block,
   `response_selection:"id_token.direct"`, the verbatim `DEFAULT_SCOPE`), long DatPop,
   DAT in `authorization`/`x-auth-originator`. Returns the 1-hour id_token + a rolled
   `sso_session_id`. Read **`id_tokens[0]["id_token.direct"]`**, never the top-level
   `access_token`. (`tlife_auth.py` → `async_mint_id_token`.)
3. **API poll** — send that id_token + a per-call SyncUP-API PoP (§4, §8).

---

## 7. The integration (what's built)

HACS custom integration, single self-guided mode (`MODE_TLIFE_API`, auth
`AUTH_TLIFE_POP`). The former **demo** and **webhook push** modes were removed (PR #5),
along with their blueprint and `update_vehicle_state` service. The only service now is
`syncup_drive.refresh`.

| File | Role |
|---|---|
| `tlife_dat.py` | DAT self-provision crypto + flow (`DeviceKeyMaterial`, `self_provision_dat`, DH/AES, body/header builders) |
| `tlife_auth.py` | `ras` login + id_token mint: `async_ras_login` (password → `ras/v3/code`), `async_mint_id_token`, `build_dat_pop` (hex `edts`), snake_case `device`, `extract_id_token` |
| `pop.py` | SyncUP-API PoP signer (`PopSigner`, base64url `edts`, `hash:"Base64"`, `public_pem()`) |
| `auth.py` | `AuthConfig` + `SyncUpDriveAuthManager`: headless DAT + id_token refresh, persistence across restarts |
| `config_flow.py` | guided setup: credentials → self-provision → browser-assisted MFA (shows the sign-in URL, takes the pasted `localhost` redirect) → finalize; plus reauth + options |
| `tlife.py` | `TLifeApiClient`: POSTs `fetch/dashboard`, maps DRIVE "things" → `VehicleState` |
| `api.py` | generic REST client + `endpoint_profile` parser (legacy `bearer`/`oauth2` path; present + tested but **not** wired into the guided flow) |
| `const.py` | hosts, endpoints, `CONF_*`, `AUTH_*`, diagnostics redaction sets |
| `coordinator.py`, `__init__.py` | coordinator + setup wiring + `refresh` service |
| entities | `device_tracker.py`, `sensor.py` (12), `binary_sensor.py` (7), `entity.py`, `diagnostics.py` |

Endpoints are built in (no base URL to paste). The config flow never asks for a token,
endpoint profile, auth mode, or key material — keys are generated and the DAT is
self-provisioned automatically. Tests: ~103 pass, ruff clean; `test_tlife_dat.py`
includes an offline *fake brass server* that does the real server-side DH + AES decrypt.

---

## 8. Data layer (confirmed call shapes from the capture)

All on `https://t-life.t-mobile.com/syncup/v3/auth/*`, each carrying the id_token trio +
a **SyncUP-API PoP** (base64url, `hash:"Base64"`). The integration currently polls only
`fetch/dashboard`. See RECON for the endpoint table.

- `POST fetch/dashboard` → 200. Body `{isSyncupUser, refresh:{hsiRefresh, storeRefresh,
  syncupRefresh}, storeDistance}`. PoP `ehts` ends `…;http-method;body` (POST, **no `uri`**).
- `GET  fetch/thingsById/{thing-id}` → 200. PoP `ehts` ends `…;http-method;uri`.
- `GET  fetch/location-history?after&filter&limit&thing-id` → 200.
- `GET  drive/things/{thing-id}/trips/{trip-id}` → 200.
- `POST signalr/negotiate` → 200 (Azure SignalR push; live location/trip channel).
- `POST devices/push/register/device` → 400 (needs a valid FCM/APNS push token; not
  needed for polling).

`tlife.py`'s `map_dashboard` reads `data.syncupResponse.items[]` + `.devices[]`; a DRIVE
thing (`thingType == "DRIVE"`) maps to a vehicle (location, battery mV→V, fuel %, parked/
ignition/engine status flags via the `has*` presence flags).

### 8a. What a working data call actually needs (2026-12-26, from live tries)

A live end-to-end attempt (self-provision → mint → poll, driven through the real
`TLifeApiClient`) got as far as the dashboard and surfaced the real requirements. These
are now **implemented and the PoP/ehts are byte-verified** against the capture:

- **PoP trailer (fixed):** POST signs `…;http-method;body` (no `uri`); GET signs
  `…;http-method;uri` (no body). `pop.DEFAULT_EHTS_FIELDS` is the dashboard/thingsById set
  (minus the trailer, which the signer appends). Byte-reproduced from the capture.
- **App-identity headers (baked):** `Syncup-Product:DRIVE`, `app-version`, `build-number`,
  `channel-id:APP`, `application-id/app-name/origin-application-id:TLIFE`, `device-model`,
  `user-agent:okhttp/4.12.0`, **`token-type-loa:loa2`** (data calls; the ras mint uses
  loa0), etc. — `tlife._COMMON_APP_HEADERS`. Forge-able, like `RAS_DEVICE_META`.
- **`session-id`** = the `ras/v3/token` **`session_number` response header** (rolls each
  mint; captured in `IdTokenResult.session_number`, stored in `CONF_SESSION_ID`).
- **`x-kyobi-deviceid`** = client-generated 16-hex, stable per entry (`CONF_KYOBI_DEVICE_ID`).
- **`x-kyobi-participantkey`** = response header of a **profile bootstrap** call,
  `POST profile/v2/fetch/profile` (body `{"additionalProductNames":["CX_EDGE_UNIVERSAL_ID"],
  "ageSignal":"NA"}`), which uses its own `ehts` (`tlife.PROFILE_EHTS`) — no Syncup-Product,
  adds the `x-kyobi-*` identity set + `x-kyobi-childsessionid`.

### 8b. The `swk` upgrade — now fully wired (2026-12-28)

**The SyncUP gateway rejects (401) the raw `ras/v3/token` id_token.** The data calls use a
**device-key-attested** id_token whose `amr` includes **`swk`**, minted by a further call
that is **now implemented end-to-end** (`tlife_auth.async_nas_app_auth`), with every field
byte-verified against the 12.6.1 capture:

- `POST brass.account.t-mobile.com/nas/v1/app/auth`, authed by the **DAT** as a
  **`Bearer` token**: `authorization: "Bearer <DAT>"` while `x-auth-originator` is the
  **bare** DAT. This is **nas-specific** — `ras/v3/token` sends the bare DAT in both. Sending
  the bare DAT in `authorization` here is rejected **HTTP 401 `{"code":"Security-1001",
  "userMessage":"Unauthorized"}`** (observed live 2026-12-28; fixed in `async_nas_app_auth`).
  `token-type-loa: loa0`, PoP = **SyncUP-API flavour** (base64url `edts`,
  `hash:"Base64"` — *not* the hex DatPop), `ehts` = `RAS_POP_EHTS` with `http-method` before
  `body` (`tlife_auth.NAS_POP_EHTS`, verified exact; the PoP signs over the `Bearer`
  `authorization` value). nas also reports device permissions as granted
  (`device-{push,bio,location}-permission: true`). Response
  `data.idTokens[0]["id_token.direct"]` is the `swk` token (`amrStatus.{swkr,swk}` ==
  `completed`). Call order (capture): `sdk-form-submit` 302 → `ras/v3/token` sso mint →
  `ras/v3/getProfile` → **`nas/v1/app/auth`** — no swk pre-enrollment step.
- Body (keys verified to match the capture exactly): `oauthParams` (`amr:"swkr swk"`),
  `app` (`NAS_APP_META`), `device` (`NAS_DEVICE_META` + the three crypto fields below),
  `user`.
  - `device.cnf` = our **PoP public PEM** (`pop_public_pem`), **byte-identical to the DAT's
    own `cnf` claim** (confirmed by fingerprint).
  - `device.deviceAuthPublicKey` = SPKI PEM of a **2nd generated RSA key** (the "device-auth"
    key), distinct from the PoP/`cnf` key. Generated once and **persisted**
    (`CONF_DEVICE_AUTH_PRIVATE_KEY` / `AuthConfig.device_auth_private_key_pem`).
  - `device.deviceAssertion` = a **PS256** JWT (`build_device_assertion`), header
    `{alg:PS256,typ:JWT}`, claims **in order** `iat, exp(=iat+305), msisdn, user_id,
    device_id, client_id:"TWorld", cnf, iss:"ASDK"`, where `cnf` = `base64(DER SPKI)` of the
    device-auth key; **signed by the device-auth key** with RSASSA-PSS (MGF1-SHA256, salt
    length **32**, pinned via `cryptography` not PyJWT — the server verifies the signature
    against the embedded `cnf`).
  - `user.sessionJWT` = the **top-level `sessionJWT` in the `ras/v3/token` response** (not a
    separate call).
  - `user.accountPicker.ban` + the assertion `msisdn` come from the **`access_token`'s
    `accountPicker` claim** (`{ban, msisdn, bb}`) in the same `ras/v3/token` response (the
    earlier §8b guess of `ras/v3/getProfile` was wrong — `getProfile` returns only
    `firstName`; `msisdn` also equals the id_token `nonce` claim, used as a fallback).

`async_mint_id_token` now surfaces these inputs (`access_token`, `sessionJWT`, `user_id`,
derived `ban`/`msisdn`) on `IdTokenResult`; `auth._async_refresh_tlife_pop` and both
`config_flow` login paths generate/persist the device-auth key and feed them to
`async_nas_app_auth`. All headless (no browser). **Still unverified live** (needs a fresh
sso session + a non-throttled brass window — see §9); the request is complete and its
structure/crypto are offline-verified against the capture.

**Live-verification tooling is now ready (2026-12-28).** `async_nas_app_auth` takes an
optional `details` out-param that captures the raw nas response (`http_status`,
`amr_status`, `payload`) for diagnostics — production callers ignore it, unchanged — and
`tlife_auth.extract_amr_status` pulls `data.amrStatus`. `tools/mint_id_token_probe.py`
grew a `--full` mode that drives the **whole** live data path through the integration's
own code — self-provision DAT → `async_mint_id_token` → `async_nas_app_auth` (swk) → the
real `TLifeApiClient` profile bootstrap + `fetch/dashboard` → `map_dashboard` — and prints
a PASS/FAIL for (a) `amrStatus.{swkr,swk}==completed`, (b) dashboard 200, (c) a real
`VehicleState`. Its `--self-test` exercises that full chain offline against a URL-routing
fake transport (still green; 110 pytest + ruff clean). The local capture harness that
fires it inside the single pre-roll window is rebuilt at
`scratchpad/catch_and_mint.py` (local-only, handles secrets — never committed; see §9 #1).

---

## 9. Proven / unproven / open questions

**Proven live** (do not re-derive):
- DAT self-provision with HA's own fresh RSA+DH keys → HTTP 200/200, DAT `cnf` ==
  HA's RSA public key. Replaying `Device_Attributes`+`Device_PK` mints a fresh DAT.
- `ras/v3/code` password call + its 4-header PoP → 200 + `web_view_url` + device active.
- The `ras/v3/token` sso-mint **request format** is accepted: the one probe that reached
  it passed DAT, DatPop, body, and snake_case device validation and got to **session
  evaluation**, failing only with `400 "Please Login with Password"` because the fed
  `sso_session_id` was ~13 h old / already rolled. (Not `"Unauthorized client"` — the
  plumbing downstream of 2FA is correct.)
- **id_token mint from a *fresh*, *pristine* session → PASSED (2026-12-26).** A verified
  `sso_session_id` + `user_id` captured from the patched app's `sdk-form-submit` 302
  redirect, exchanged against HA's **own** freshly self-provisioned DAT (fresh RSA+DH
  keys), returned a 1-hour `cnf`-bound id_token (len 3644, TTL 3599 s) — reproduced twice.
  The server does **not** bind the sso to the originating device's DAT (cross-device mint
  works). Method/constraint in question #1 below.
- The whole §4 crypto spec.

**Not yet verified live:**
- Any **fully HA/user-only end-to-end login** (no instrumented app). The 2FA still had to
  be completed in the patched app's webview; the browser-assisted paste (shipped design)
  bounced in a real browser.
- The integration's **data-layer** calls against the live API. **Live run 2026-12-28 (fresh
  patched-app capture):** self-provision DAT → `ras/v3/token` id_token mint **both confirmed
  live again** with a fresh session (cross-device; `ban`/`msisdn`/`sessionJWT`/`session-id`
  all extracted from the live response). The **`swk` upgrade `nas/v1/app/auth` fails HTTP 401
  `Security-1001 Unauthorized`.**

  **Root cause (fully diagnosed 2026-12-28 — it is NOT a request-construction bug).** nas is
  authed by the **DAT**, not the sso — so it was probed in isolation (self-provision DAT +
  `nas`, *no login*, repeatable, no throttle). Findings:
  - Our nas request is **byte-and-crypto-identical** to the working `flows.mitm` app request
    on every non-secret field: DAT structure + claims (same `security.serverPublicKey`,
    `datEnrichmentType:none`), `device.cnf`==`DAT.cnf`==our PoP key, PoP header+ehts, and the
    PoP **edts recomputes exactly** (verified by reversing the capture's edts); the working
    nas PoP is signed by the **PoP/cnf key** (not the device-auth key) — as our code does; the
    PS256 `deviceAssertion` and body keys/values all match.
  - **Triage (shared DAT, body-mutation variants):** a **broken PoP → a *different* error**
    (`400 "PoP token is either invalid or has expired"`), proving our PoP/DAT **are accepted**.
    With a valid PoP, **every** body variant — Bearer vs bare DAT, assertion present/garbage/
    absent, `deviceAuthPublicKey` absent, `amr` dropped, dummy vs real `sessionJWT` — returns
    the **same** `401 Security-1001`. So the server validates the PoP, then rejects on an
    **authorization/entitlement** decision that is **independent of the request body**.
  - **Conclusion:** our self-provisioned DAT is **authenticated but not authorized** for the
    swk `app/auth` operation. The app's DAT is authorized because it **completed the
    password+2FA login that binds that DAT to the account**; the cross-device sso-mint (which
    the id_token mint tolerates — sso is not DAT-bound) does **not** create that binding, so
    nas refuses our DAT. **This is a newly-identified, structural blocker for the data path:
    the swk/data calls appear to require the DAT that itself logged in, whereas the id_token
    mint is happy cross-device.** It is distinct from (and harder than) the earlier guesses.

  Code now matches the capture exactly anyway (`authorization: "Bearer <DAT>"` + device
  permissions `true` + `accept-encoding`), and `async_nas_app_auth(details=…)` captures the
  response (status/headers/body) for diagnostics — but these do **not** clear the 401; the
  entitlement gate does. **Open question #4 (below) is now the frontier for the data path.**
  **Capture build gotcha:** use the frida-gadget-free build — `fast/final/base-aligned.apk`
  has frida-gadget injected which crashes the obleffycjl packer (`UnsatisfiedLinkError` on
  `LauncherActivity.onCreate`); install `fast/signed-base.apk` + `fast/final/arm64.apk` +
  `fast/final/xxhdpi.apk` (same cert `7a72b745…`, no gadget). USB capture: `adb reverse
  tcp:8080 tcp:8080` + `adb shell settings put global http_proxy 127.0.0.1:8080`, mitm CA
  already trusted on the Pixel 7.

**Decisive open questions (in priority order):**
1. **ANSWERED YES (2026-12-26): a phone-captured verified `sso_session_id` mints an
   id_token against *HA's own* self-provisioned DAT.** Cross-device binding is **not**
   enforced, so the phone-free crypto design is confirmed; the only remaining problem is
   *obtaining* a fresh session (now question #2). **Method that worked** (see
   `scratchpad/catch_and_mint.py`, local): a `mitmdump` addon on the patched app's proxied
   traffic (a) parsed the `access_token` JSON out of the `POST ams/v1/sdk-form-submit` 302
   `Location` → `{sso_session_id, user_id}`, (b) **blocked the app's own `ras/v3/token`
   sso-mint** (any such POST whose body carries `sso_session_id`) so the captured sso was
   never rolled, then (c) fired `tools/mint_id_token_probe.py --generate-keys
   --session-file …`, which self-provisions a fresh DAT and mints. **The one hard
   constraint:** the sso is single-use/rolling — HA must mint it **before** the app does,
   or it comes back stale (`400 "Please Login with Password"`, exactly the old failure).
2. **Is there any HA/user-side way to complete the 2nd factor and obtain a fresh verified
   session *without* the instrumented app?** This is now the whole frontier. Candidates:
   (A) browser paste — **one real-browser test failed**; (B) push_bio headless — blocked
   (challenge bound to the phone's key); (C) capture via the patched app + proxy, blocking
   the app's sso-mint — **proven to work (#1)** but needs the instrumented app and is not a
   normal-user flow. C is the only path with no known blocker; the open work is making it
   practical (e.g. a documented one-time capture, or a lighter interception than full MITM).
3. **Reconcile the password endpoint** (§5c): app uses `ras/v3/token`+long PoP; integration
   uses `ras/v3/code`+4-header. Confirm whether HA must use `ras/v3/code`.
4. **(NEW — the data-path frontier) How is a DAT *authorized* for `nas/v1/app/auth` (swk)?**
   Live+isolated probing (2026-12-28, §9 "not yet verified live") proved the nas 401
   `Security-1001` is an **entitlement** decision, body-independent, that fires *after* the
   PoP is accepted: our self-provisioned DAT authenticates but is not authorized, whereas the
   app's DAT is (it completed the password+2FA login). The id_token mint is cross-device, but
   the swk/data path is **not** — it seems to require the DAT that logged in. Candidates to
   investigate (prefer the isolated no-login nas probe, `scratchpad/nas_probe.py` /
   `nas_triage.py`, to avoid password throttling): (A) does doing the **password first factor
   with our own DAT** (`ras/v3/code`, already 200) authorize it enough, without finishing
   2FA? (B) is there a DAT/device **association/enrollment** call that binds a
   freshly-provisioned DAT to the authenticated account post-sso? (C) must the data path use
   the **phone's own** DAT (defeating phone-free for data) — i.e., is swk fundamentally
   same-device? Resolving this is now the gate on the whole headless data poll; the mint
   itself is done.
   **Ruled out 2026-12-28 (no-login tests):** (i) **device identity alone is NOT the gate** —
   self-provisioning a DAT with the owner's *real* device-id (`usn` == the phone's, from the
   capture) still returns `401 Security-1001`; (ii) the cross-device **sso-mint does not
   authorize** our DAT (live run minted then still 401). So authorization is a property set on
   the DAT **at login time** (it fires before `sessionJWT` is checked), tied to the DAT
   *owning* an authenticated session — not to the device id, and not to a later mint. That
   points at candidate (A): the DAT must present itself during the **password first factor**
   (`ras/v3/code`/`ras/v3/token`). Testing (A) needs one real password call (throttle/lockout
   risk — the owner was locked out 24 h on 2026-12-27 after disabling MFA), so it is gated on
   explicit owner consent and must not be retried on a 408.
   **Candidate (A) attempted 2026-12-28 — BLOCKED, inconclusive:** two scripted `ras/v3/code`
   password calls with our own DAT, ~1 h apart (with explicit owner consent, creds from a
   gitignored local file, deleted after each run, no retry), **both returned `408 Request
   Timeout`** — the call never reached a credential verdict, so whether the first factor
   authorizes the DAT is still unknown. Context that reframes the 408 as a *password-endpoint*
   block, not an account/request fault: (a) the same session's mint path hits `ras/v3/token`
   **successfully, headless** — so brass is reachable and our PoP/DAT are fine; only the
   credential-submission endpoint 408s; (b) the owner's two real phone logins in between
   **succeeded**; (c) the working capture (`cap/flows.mitm`) contains **no `ras/v3/code`** at
   all — the real app does its password factor via `account.t-mobile.com/ams/v1/sdk-form-submit`
   (Akamai webview, 302) + `ras/v3/token` (long PoP). So the 408 is most consistent with
   rate-limiting or **Akamai bot-detection on the scriptable credential endpoint** (no sensor
   cookies), which a longer wait may not clear. Note too that even a *successful* `ras/v3/code`
   returns an **MFA challenge** (`web_view_url` + pending sso), so it likely would not bind the
   DAT without completing 2FA regardless. This pushes the frontier toward **candidate (D):**
   use a spare **donor Android phone** running the frida-gadget patched build, hooking `asdk`
   DAT provisioning so the real app completes a full webview+2FA login bound to **our**
   self-provisioned DAT — the only path that yields a fully-logged-in DAT on our own key
   material, and it rides the app's real Akamai sensor so it sidesteps the password-endpoint
   408 entirely. (Owner has offered spare Android devices for this.)
   **DECISIVE 2026-12-28 (offline capture re-analysis) — the swk gate IS the login wall (§5).**
   Mapping the full `flows.mitm` login order resolved *how* a DAT gets authorized:
   `dat/v2/initRegistration`+`dat/v2/token` (provision DAT) → **`ras/v3/token` _password grant_**
   (HTTP 200) → `ivs/v1/meta` + `ams/v1/token` webview MFA → final `ras/v3/token` exchange. The
   password `ras/v3/token` is **DAT-bearer + a long RS256 DatPop** (34-field ehts incl.
   `authorization;…;body`, NOT the 4-header PoP) and its body `device.device_id` **equals the
   DAT's own `usn`** (both the same `urn:gsma:imei:<redacted>` value), and it returns the MFA challenge
   (`web_view_url` + `sso_session_id` + `sessionJWT`). So **the authorized DAT is simply the DAT
   that presented itself in the password `ras/v3/token` and then finished MFA** — the returned
   sso is bound to *that* DAT. This explains everything: the cross-device **mint** worked because
   the sso→id_token exchange is lenient about which DAT presents it, but **swk checks the DAT owns
   the login**, so our self-provisioned DAT (which never logged in) is rejected. Candidate A was
   right in spirit but used the wrong endpoint (`ras/v3/code`, not the app's `ras/v3/token`) and
   only the password factor (MFA must also complete). **Consequence:** authorizing our DAT for
   swk == completing a full password+MFA login with **our** DAT presenting itself — identical to
   the open login problem (§5). Two converging routes: **(H)** headless `ras/v3/token` password
   with our DAT (long PoP, `device_id`=our usn) → drive the returned `web_view_url` MFA in a
   **real browser** (genuine Akamai sensor) → capture the `localhost?...` redirect → sso bound to
   our DAT → headless mint+swk. **(D)** donor phone (T807W, confirmed a spare) running the app,
   Frida-hooking `asdk` so the app's native login (which handles Akamai MFA itself) uses **our**
   keypair as its DAT — but blocked by Frida-into-packed-T-Life (gadget crashes the `obleffycjl`
   packer; `libfrida-detector.so` posture check). H avoids the Frida blocker and reuses existing
   crypto; its only risk is whether the password `ras/v3/token` 408s like `ras/v3/code` did and
   whether a real browser clears the MFA webview. The `ras/v3/token` password grant with our DAT
   is **not yet implemented** (integration currently uses `ras/v3/code`); building it is offline
   work, and only the single live submission needs owner consent + a non-throttled window.
   **Route H progress 2026-12-28 — the authorizing login call is BUILT + offline-verified.**
   `tlife_auth.async_ras_token_login` now does the password first-factor via **`ras/v3/token`**
   with our own DAT: the long `RAS_POP_EHTS` DatPop + full app-shell headers (the live-proven
   mint's machinery) + the flat `device` object whose `device_id` = our DAT's `usn`, keeping
   `platform:"android"`; it returns a `RasLoginResult` (now also carrying `session_jwt` +
   `session_number`) with `needs_mfa`/`web_view_url`/`sso_session_id`. Our generated request was
   **byte-matched against the captured app password-grant** (header names, body keys, device
   keys, `platform`, and the exact 33-field PoP ehts all identical — `scratchpad/verify_ras_token.py`),
   same rigor as the nas verification. ruff + **111 pytest** (new
   `test_async_ras_token_login_posts_token_endpoint_with_long_pop`) green. **Still to do for H:**
   (1) a resumable login→browser-MFA→mint→swk→dashboard probe — phase A does DAT +
   `async_ras_token_login` (headless) and emits the `web_view_url`; the MFA webview is completed
   in a **real browser** (genuine Akamai sensor); phase B captures the `localhost?...` redirect's
   verified sso and runs the headless mint + swk + dashboard, asserting `amrStatus` completed /
   dashboard 200 / VehicleState; (2) the one live attempt (owner consent + a non-throttled
   window; owner drives the OTP). Open risks unchanged: whether the password `ras/v3/token` 408s
   like `ras/v3/code`, and whether a real browser clears the MFA webview.
   **Route H probe BUILT 2026-12-28 (offline self-test green).** `scratchpad/tlife_login_probe.py`
   (local-only — handles creds + the DAT/keys state file; never committed) is the resumable
   driver: **phase A** (`--start`) self-provisions a fresh DAT on our own keys, runs
   `async_ras_token_login` (creds from `$SYNCUP_CREDS`, used once, deleted after; stops on 408,
   no retry), and on the MFA challenge persists DAT + keys + pending sso + `web_view_url` to a
   gitignored state file and prints the URL; **phase B** (`--finish --redirect "<localhost url>"`)
   parses the verified sso/user from the browser redirect and runs the integration's own
   mint → `nas/v1/app/auth` (swk) → `fetch/dashboard` → `map_dashboard` via the probe's
   `full_chain_from_material(provision=False)` — reusing the **same DAT that logged in** — and
   prints the amrStatus/dashboard/VehicleState verdict. `--self-test` exercises the login call,
   redirect parsing, and the full phase-B chain offline (PASS). MFA is to be completed in the
   **built-in browser** (I drive it to the `web_view_url`, capture the `https://localhost?…`
   redirect; owner enters the OTP). Remaining: the one live attempt in a non-throttled window.
   **LIVE 2026-12-28 — phase A WORKS (no 408); browser MFA hits a session-cookie wall.**
   Ran phase A live (owner consent, creds used once + deleted): self-provisioned a fresh DAT on
   our keys, then `async_ras_token_login` (password via `ras/v3/token`) was **ACCEPTED — HTTP 200,
   MFA challenge returned** with a `web_view_url` + pending `sso_session_id` **bound to our DAT**.
   This resolves a key open risk: **the password `ras/v3/token` does NOT 408** — the earlier 408s
   were specific to `ras/v3/code`, and our self-provisioned DAT successfully presents itself in the
   app's real password endpoint. So the headless login works end-to-end *up to* MFA. **The browser
   hand-off is the remaining blocker, now precisely characterized:** opening the `web_view_url`
   (`ams/v1/token?...&iamSessionId=<our sso>...`) cold in the built-in browser 302s to
   `signin/v2/?error=defaultError` (a fresh full login), NOT the OTP step for our session — because
   `ams/v1/token` needs the **session cookie** the password step sets, which our *headless* aiohttp
   call holds but the browser never received. (All page resources incl. appsdk.js, the Akamai
   sensor, and `eui/v1/initSession` load 200; the `appsdk.js` "Cannot read properties of null
   (reading 'src')" is just the in-app-SDK bridge missing on the fallback page, and the
   `ERR_BLOCKED_BY_CLIENT`s are trackers — neither is the cause. `display=sdk` vs stripped made no
   difference.) **Root cause pinned from the capture — the MFA is an ENCRYPTED API flow, not a web
   page.** The real second factor is a `eui/v1/*` exchange the `nnlappsdk` (appsdk.js) runs via a
   native bridge: `POST eui/v1/initSession` (sends a client-generated `clientPubKey`, plaintext
   `loginHint`=msisdn, `requirePin:true`; returns `serverPubKey`, `iamSessionId`, `sessionNumber`,
   `isRSAEncryptionEnabled:true`, `capInput`/`isCapEnabled`) → `POST eui/v1/sendOtp`
   (`notificationType:sms`; `loginHint`+`loginId` now **RSA-encrypted** blobs) → [owner reads SMS]
   → `POST eui/v1/verifyOtp` (`verificationPin`/`loginHint`/`loginId` **RSA-encrypted**,
   `answerType:temp_pin`, `authenticatorType:sms_pin`; returns `accessToken`+`tmobileid`) →
   `POST ams/v1/sdk-form-submit` (form-urlencoded `accessToken=<JWT amr=[password,sms…]>`) →
   **302 `https://localhost?access_token=<JSON>`** (the verified token). Both `authorization`
   (~1522 chars) and a PoP `x-authorization` ride every `eui` call. So `ams/v1/token` cold in a
   plain browser can't work: no native bridge, no access token, no RSA session — hence the
   `defaultError` → full-login fallback. The generic `signin/v2` web login *can* do OTP in a
   browser but starts a fresh login **not bound to our DAT** (useless for swk). **Corrected §5:**
   the hand-off gap is NOT a pasteable-cookie problem — it is this `eui/v1` RSA-encrypted OTP
   protocol. **Two real paths:** (H2) replicate `eui/v1` initSession→sendOtp→verifyOtp→
   sdk-form-submit headlessly (reverse the RSA field-encryption + the `loginId`/`loginHint`
   envelope; owner supplies only the SMS code) — a build in the spirit of the DAT/PoP RE, and the
   natural continuation since the headless password step already works; or (D) donor phone + Frida
   so the app runs this `eui` flow natively on our DAT (blocked by the packer/detector). The
   `RasLoginResult` now also captures the password response's `Set-Cookie`s (`cookies` field) —
   only `ak_bmsc` (Akamai) is set, confirming cookies are not the missing piece.

### The `eui/v1` MFA protocol (route H2) — fully reverse-engineered 2026-12-28

The second factor that gates DAT authorization (and thus swk) is an encrypted `eui/v1` API flow,
not a web page. Reversed from `cap/flows.mitm` + the decompiled `com.tmobile.commonssdk`. All of
it is headless-replayable; the owner supplies only the SMS code. Hosts: guest token from
`adn.t-mobile.com`, the rest from `account.t-mobile.com` (`TLIFE_BASE_URL`/brass as captured).

1. **Guest token** — `POST adn.t-mobile.com/guest-auth/prd01/guest/v1/tokens`, **no auth**, body
   `{"cnf": "<PEM of a fresh RSA public key we generate>", "client_id": "SIDWeb"}` → `{access_token,
   id_token, refresh_token, expires_in, scope, token_type}`. The `access_token` (iss
   `api.t-mobile.com/oauth2/v6`, `sub/aud:SIDWeb`, `app_typ:guest`, `cnf`-bound) is the `eui`
   bearer. (This is an app/guest token; the DAT binding comes from the password-step sso + the
   `loginHint`, below — NOT from this token.)
2. **`POST eui/v1/initSession`** — `Authorization: Bearer <guest access_token>` + a DatPop
   `x-authorization` (short **5-field** ehts: `exp,iat,jti,v` claims + edts; confirm fields live).
   Required headers incl. `application-id: BRASS`, `x-das-tracking-id: das-<trans_id>`, `origin`/
   `referer` `https://account.t-mobile.com`, `x-requested-with: com.tmobile.tuesdays`,
   `content-type: application/json`. Body (JSON): `requirePin:true`, `flow:"actions"`,
   `loginHint:"<msisdn, PLAINTEXT>"`, `clientPubKey:"<PEM of a 2nd RSA key we generate>"` (server
   encrypts responses to it), the OAuth params (`redirectUri:"https://localhost"`, `scope` [same
   7-scope string], `clientId:"TWorld"`, `accessType:offline`, `responseType:code`,
   `approvalPrompt:auto`, `state:"false"`, `reAuth:auto`, `responseSelection:"id_token.direct"`,
   `prompt:"select_account"`, `display:"sdk"`), `deviceStateManagementId:<uuid>`,
   `dasTrackingId:"das-<trans_id>"`, `fpClient:<hex>`, `flowIndicator:"login"`,
   `transId:"<epoch_ms>_<rand>"`, `loginId:null`. Response: `serverPubKey` (PEM — the field-
   encryption key for all later calls), `iamSessionId`, `sessionNumber`, `userId`,
   `isRSAEncryptionEnabled:true`, `isCapEnabled:false` (no CAPTCHA), `capInput` (256-byte RSA blob),
   and `actions[0].smsTempPinDetails[0].phNumber` = **the encrypted `loginId` handle** (opaque;
   pass through unchanged to sendOtp/verifyOtp).
3. **`POST eui/v1/sendOtp`** (triggers the SMS) — same bearer/PoP/headers; body like initSession's
   OAuth params plus: `flow:"login"`, `notificationType:"sms"`, `resend:"no"`, `userId`,
   `loginHint:ENC(msisdn)`, `loginId:<the phNumber handle from initSession>`,
   `clientPubKey`, `transId` (same). `ENC(x)` = **`RSA/ECB/PKCS1v15`** encrypt of UTF-8 `x` with
   `serverPubKey`, standard base64 (`com.tmobile.commonssdk.utils.RSAEncryption.encryptString`;
   PKCS1 v1.5 → each call's `loginHint` ciphertext differs, `loginId` is a stable pass-through).
4. **[owner reads the SMS OTP]**
5. **`POST eui/v1/verifyOtp`** — body: `userId`, `context:"authorize"`, `answerType:"temp_pin"`,
   `authenticatorType:"sms_pin"`, `flowIndicator:"login"`, `flow:"login"`,
   `verificationPin:ENC(<otp>)`, `loginHint:ENC(msisdn)`, `loginId:<handle>`, `uniqueKeyFor2FA:true`,
   `setTrustedDevice:false`, `clientPubKey`, OAuth params, `transId`. Response: `accessToken`
   (amr=[password,sms…]), `accessTokenTtl`, `tmobileid`, `userId`, `serverPubKey`.
6. **`POST ams/v1/sdk-form-submit`** — `content-type: application/x-www-form-urlencoded`, form
   `accessToken=<the verifyOtp accessToken>` (+ remaining form fields — the ~3.9 KB body is not yet
   fully mapped; capture its exact fields before building this hop) → **302
   `https://localhost?access_token=<JSON {access_token, sso_session_id, user_id, …}>`**.
7. **Parse that redirect** → the verified `sso_session_id`/`access_token` bound to OUR DAT → feed
   the existing headless mint → `nas/v1/app/auth` (swk) → dashboard (reusing the DAT from the
   password step). This is `tlife_login_probe.py` phase B.

**Build status 2026-12-28 — BUILT + verified: guest mint, encryptor, PoP, and the 3 eui calls.**
Implemented in `tlife_auth.py` with tests (115 pytest, ruff clean): `async_guest_token`/
`GuestTokenResult`; `rsa_pkcs1v15_encrypt` (round-trip tested); `build_eui_pop`/`eui_pop_edts`
(RS256, `v`/`jti` claims, **base64url(sha256)** edts — verified to reproduce the capture; ehts
`accept-language;language-pref;application-id;x-das-tracking-id;body`, signed by the cnf/clientPubKey
key); `async_eui_request_otp` (initSession+sendOtp) + `async_eui_verify_otp`, with body builders
`build_eui_init_body`/`build_eui_send_otp_body`/`build_eui_verify_body` and `extract_eui_login_id`.
The three eui requests were **structurally byte-matched to the capture** (body-key sets, header
names, PoP ehts all identical — `scratchpad/stage1_build_eui.py`). The guest-token `cnf` == the
`initSession` `clientPubKey` == **one RSA key we generate**; the eui PoP is signed by it.
**The one REMAINING unknown is `ams/v1/sdk-form-submit`'s PoP `body`** (ehts `accept-language;body`):
none of the obvious representations (urlencoded form with/without the pop/auth fields, in sent
order, `quote`/`quote_plus`/raw; JSON of the fields; accessToken alone; raw body slices) reproduce
its edts — resolve by reading the webview's `appsdk.js` (served from
`account.t-mobile.com/sap/v2/nnlappsdk-9.2.0/js/`) or capturing another sample. Its form fields are
known (`accessToken`=verifyOtp.accessToken, `scope`/`expiryDate`/`tmobileId`=tmobileid/
`userId`=`uid:U-…` all from the verifyOtp response, `redirectUri` `https://localhost`, `state`
`false`, `transId`, `authorization`=a guest token, `accept-language` `en`) → **302
`https://localhost?access_token=<JSON {access_token, sso_session_id, sso_session_ttl, tmobileid,
user_id, user_input}>`** = the verified sso bound to our DAT. Fallback ideas to try live: submit
`sdk-form-submit` without a perfect PoP (it's a browser-origin form — the PoP may be best-effort),
or test whether the original password-step sso is mintable once verifyOtp has completed MFA for that
user. **Then remaining:** wire eui into `tlife_login_probe.py` (phase A2 = guest+initSession+sendOtp;
owner reads SMS; phase B2 = verifyOtp+sdk-form-submit → sso → existing mint→swk→dashboard), and the
live run (fresh phase-A sso + the owner's SMS code in one sitting; the sso is short-lived, ~5 h).

**Ruled out:** on-device Frida key extraction (T-Life's `obleffycjl` packer wipes smali
edits; `libfrida-detector.so` reports "device posture"). Pure static RE avoided all of
it, and self-provisioning made phone key-extraction unnecessary anyway.

---

## 10. Local workspace (on the user's machine, NEVER committed)

These persist across sessions and are the source of truth for every request shape. All
contain secrets — treat like passwords.

| What | Path | Notes |
|---|---|---|
| **Decrypted capture** of a full working T-Life login + SyncUP data flow | `/media/sundar/5AEF89230B4AE078/tlife-work/cap/flows.mitm` | **SECRET.** Read with **system** `python3` + `from mitmproxy.io import FlowReader` (the frida venv lacks mitmproxy). Holds tokens, VIN, GPS, session ids. |
| **Unpacked `asdk` SDK sources** (the RE goldmine) | `/media/sundar/…/Downloads/com.tmobile.drive.apk_Decompiler.com/sources/` | Decompiled standalone SyncUP DRIVE app `com.tmobile.drive` 1.11.0; bundles the same `com.tmobile.asdk`/`datsdk`/`popsigning`/`ras` SDK as T-Life but **unpacked** (T-Life ships it packed as `assets/obleffycjl.szip`). Key files: `popsigning/CryptoUtils.java`, `DHKeyPairHelper.java`, `RsaKeyPairHelper.java`, `datsdk/dat/tasks/GetDatFromNetworkTask.java` + `dat/s.java`, `InitDeviceDetailsTask.java` + `dat/n.java`/`dat/r.java`, `ras/b.java` (=`ras/v3/code`) / `ras/a.java` (=`ras/v3/token`), `assets/environment.json` (`Config.PROD.*`). |
| Extracted (rolled, likely stale) sessions from the capture | `/media/sundar/…/tlife-work/extracted-session.json` | Session ids; local only. |
| Patched/re-signed T-Life 12.6.1 split APKs + keystore | `/media/sundar/…/tlife-work/fast/` (`final/`, `objwork/`; `key.jks`, storepass `android`, cert sha256 `7a72b745…`) | NSC swapped to trust a user CA; used for the decrypting capture. |
| T-Life APK splits (native libs: `libobleffycjl.so`, `libfrida-detector.so`, `libTMXProfiling*`) | `/media/sundar/…/tlife-work/fast/{com.tmobile.tuesdays.apk,config.arm64_v8a.apk,config.xxhdpi.apk}` | arm64 split holds the native libs. |
| XAPK | repo root `T-Life_12.6.1_APKPure.xapk` (gitignored) | APKPure mirror. |

**Devices & box:** Pixel 7 "panther" (Android, **unrooted**, stock T-Life 12.6.1, **not
debuggable** — no `run-as`/adb backup, so adb can't read T-Life storage; the patched
build is the only capture route). Moto E (rooted LineageOS/Magisk) is too old for current
T-Life. This Linux box has `apktool` 3.0.2, `apksigner`, `zipalign`, `java` 21, system
`python3` (with `mitmproxy` + `cryptography`); missing `patchelf`, `frida`/`objection`
(pip-installable), `baksmali`/`smali` CLIs. The big data drive is **exFAT**
(case-insensitive) — `apktool d`/baksmali collide there; decompile on **ext4** (a
scratchpad on `/`).

---

## 11. Standing conventions

- **Never commit** `flows.mitm`, tokens, DATs, `sso_session_id`/`user_id`, device UIDs,
  real IMEI, VINs, GPS, app bundles, or raw captures. Analysis scripts live in the
  session scratchpad, not the repo. Structure and local paths only in committed docs.
- Live calls to `brass.account.t-mobile.com` use the owner's **own** account for
  interop — allowed, but **minimize** them; repeated password attempts get throttled
  (`408 Request Timeout` / rate-limit). Space them out; prefer the isolated mint probe
  over re-hitting the password endpoint.
- The maintainer explicitly authorized scripting the password login **for their own
  account/project** (this overrode the original handoff's "never script the password
  login" note). The never-commit-secrets rule stays in force regardless.
- Downloaded APKs/archives are **untrusted**: keep each in its own dir, pass paths as
  args, run any Python that reads them with `python3 -I`. In `curl`, use `--form-string`,
  not `-F`.

---

## 12. Documentation map

| Doc | Owns |
|---|---|
| **this file** | overview, status, repo/branch state, auth-model summary, login wall, open questions, local workspace, conventions |
| [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md) | backend hosts, the `syncup/v3/auth/*` endpoint table, two-app architecture, historical recon & dead ends |
| [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md) | the proven DAT + PoP crypto spec (DH group, KDF, `Device_Attributes`, both PoP flavors) |
| [`API_DISCOVERY.md`](API_DISCOVERY.md) | how to capture your own T-Life session and redact it (RE/developer toolkit) |
| [`../README.md`](../README.md) | user-facing install + entities |

**Private per-project memory** (not in the repo; maintainer's machine) seeds this file:
`~/.claude/projects/-media-sundar-…-syncup-drive/memory/` — `unpacked-asdk-sources`,
`tlife-login-flow`, `tlife-mint-probe-result`, `maintain-knowledge-base`, indexed by
`MEMORY.md`. Keep this doc in step when those change.
