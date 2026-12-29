# SyncUP DRIVE (T-Life) — Project Knowledge Base

> **Read this first.** This is the single, authoritative, pick-up-cold record for the
> project. It supersedes the three overlapping notes that earlier sessions each wrote
> separately (`AGENT_MEMORY.md`, `PROJECT_MEMORY.md`, `TLIFE_KNOWLEDGE_BASE.md`, now
> removed). Deep specs live in two companion docs this one links to:
> [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md) (backend hosts, endpoints, call
> shapes) and [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md) (the
> DAT + PoP crypto spec).
>
> **Last updated:** 2026-12-29.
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

**Forward path now in code (2026-12-28):** the **app-host relay** — letting the real
T-Life app on a donor phone mint the `swk` tokens and relaying them to HA — is
implemented end to end as a new auth mode (`AUTH_TLIFE_RELAY`): a standalone local relay
service (scratchpad, never committed) plus HA's consumer side
(`relay_client.py`, config-flow + wiring), with offline tests. **Proven live 2026-12-28**
on the donor phone (TCL T807W): the relay captured the real app's live token + dashboard
and the integration's `map_dashboard` produced the actual vehicle (data strategy). In the
same run the DRIVE dashboard was seen returning **200 with a non-`swk` id_token**, so the
`swk` requirement in §8b is conditional, not hard (see the §8b live-finding note). See
[`APPHOST_RELAY.md`](APPHOST_RELAY.md) and §9 question #2(C).

**CORRECTION (2026-12-29): entitlement is NOT device-bound — it is the login 2FA, which is
device-agnostic. The fully-headless path is reopened.** The maintainer confirms T-Life
installs and works **fully on any Android device** after a plain login (no per-device/SIM/
hardware limit). This is consistent with our evidence (DAT key is *software*, not keystore;
the SIM/EAP-AKA DAT path is unused for data — confirmed in the newly obtained **unpacked
T-Life 10.1.2** tree, see §10). So the earlier "phone-free is blocked / only same-device DAT
for data" framing was **too pessimistic**: the data DAT is the L&E self-provisioned one, and
what *entitles* it is simply **completing the login's 2nd factor**, which binds the session/
`sso` to whichever DAT did the `ras/v3/token` password grant. Re-reading the 12.6.1
`cap/flows.mitm` login: `ras/v3/token` (password) → `ivs/v1/meta` → a **NokNok webview**
`account.t-mobile.com/sap/v2/actions` (loads `nnlappsdk-9.2.0`) → `eui/v1/initSession/sendOtp/
verifyOtp` (SMS OTP) → `ams/v1/sdk-form-submit` 302 `localhost?access_token={sso}`. That 2FA
is just SMS run by a web page — device-agnostic — so a headless HA login is a **solvable
2FA-binding problem, not a wall** (past stalls were protocol details: headless `eui` reached
`verifyOtp 200` but bound to the wrong session; a cold browser → `defaultError`).

**LEAD RESOLVED (2026-12-29) — `bas/v3` is NokNok FIDO UAF (biometric device-auth), NOT a
fresh-device SMS login; it does not by itself defeat the entitlement wall.** Static RE of the
unpacked 10.1.2 `bassdk`/`bas`/`com.noknok` + a read of `flows.mitm` (no live calls) settled
it:
- `bas/v3/*` wraps NokNok `AppSDK2` UAF. `bas/v3/reg/*` = enroll a device authenticator;
  `bas/v3/auth/*` = authenticate with an enrolled one (the `push_bio`/`fpt` 2nd factors).
  Authenticator = Android-KeyStore key + fingerprint matcher, EC **P-256**, attestation
  **BASIC_SURROGATE** (self-signed — *crypto is reproducible in Python*, no HW attestation).
- **It is gated behind an already-completed login.** `bas/v3/reg/init` (`bas/i.java`)
  **requires** an `sso_session_id` + `UserInfo`; `reg/finish[/code]` (`bas/o.java`) carries a
  NokNok UAF assertion and has **no OTP/SMS field** — the `/code` suffix = OAuth
  `response_type=code`, **not** an SMS code (my original reading was wrong). `bas/v3/auth`
  needs a prior registration. There is **no `sms_temp_pin`/OTP handling anywhere in native
  asdk** — SMS 2FA is only the account.t-mobile.com webview/eui flow. `flows.mitm` contains
  **zero** bas/v3 calls (the account logged in via SMS/eui). So bas is a *return-login*
  convenience, not selectable as a bootstrap, and offers no brass-native SMS path.
- **One genuinely new, untried candidate it opens** (bas/v3 is entirely on **brass**, so it
  dodges the brass↔account bridge that killed eui): (1) bootstrap once — eui SMS login →
  completed sso → `bas/v3/reg` **HA's own software (surrogate) authenticator** authed by
  **HA's DAT**; (2) steady state, fully phone-free — `ras/v3/token`(pw) → `validate_2nd_factor`
  → `bas/v3/auth` with HA's authenticator → sso bound to HA's DAT → mint → data.
- **PROBE RUN (2026-12-29, live, 1 brass call) — GATE CLEARED.** `bas/v3/reg/init` POSTed with
  HA's own freshly self-provisioned DAT + brass DatPop (hex, 4-header `signPostWithPop`) + a
  real eui-verified sso returned **HTTP 400 `Missing_Param: "message"`** — a NokNok
  *handler* error, **not** a gateway `401/403`. So brass **accepts HA's self-provisioned DAT +
  PoP on this endpoint** (the eui↔brass wall that killed data-poll does **not** apply here).
  What it does **not** yet prove: the handler rejected on the empty placeholder `message`
  *before* validating `sso_session_id`, so sso-bind is unconfirmed; and entitlement needs a
  real UAF registration `message` (= build the authenticator). Lead upgraded from "unproven
  hinge" to **"gate open — build the surrogate authenticator to send a real UAF `message`,
  then test sso-bind + whether the completed reg entitles the DAT for data."** App-host relay
  stays the shipped data path until that is proven. See §9 Q#4 and §10; full notes + the probe
  (`bas_reg_init_probe.py`, secret workspace) in the session handoff file.
- **SURROGATE AUTHENTICATOR BUILT (2026-12-29, offline-verified, no new live calls).** Pure-Python
  FIDO-UAF v1.0 software authenticator (`bas_uaf_authenticator.py`, secret workspace) reproduces
  the NokNok `KsUafAuthenticatorKernel` **BASIC_SURROGATE** path: label `NNL_KS_SFT_UAF`, AAID
  `4e4e#4013`, EC **P-256** (UAF_ALG_SIGN_SECP256R1_ECDSA_SHA256_**RAW**), pubkey ECC_X962_RAW,
  self-signed KRD (`TAG_UAFV1_REG_ASSERTION`→`KRD`+`BASIC_SURROGATE{SIGNATURE}`), plus the exact
  NokNok `message` envelope (`AppSDK2.initOperation(REG)` for reg/init; `process()` for finish).
  The crypto core is **native** (`libakuaf.so`) so it is implemented to UAF v1.0 spec; a few
  byte knobs the native lib/server own (ASSERTION_INFO authenticatorVersion, whether
  TAG_FINAL_CHALLENGE is the hash, counter endianness) are spec-default + documented, and only
  live acceptance (or a captured reg) can confirm them. Full-registration harness
  `bas_reg_probe.py` drives self-provision→sso→reg/init(real envelope)→decode UAF request→
  surrogate assertion→reg/finish[/code]; both offline self-tests pass. **Next (needs a fresh sso):**
  run `bas_reg_probe.py --live --sso-file sso.json` (or `--init-only` first, the cheap gate: does
  reg/init's policy accept AAID `4e4e#4013`?). The two real unknowns the live run decides: (1) does
  the server policy accept our self-chosen surrogate AAID, and (2) does a completed reg entitle the
  DAT for data.
- **LIVE REG/INIT RUN 2026-12-29 — reached the NokNok FIDO server; stopped at a server-side 4408.**
  The headless path is reachable **all the way through the BAS gateway**: DAT + brass DatPop + sso +
  every required param + the real NokNok init envelope are all ACCEPTED (errors advanced
  `message`→`trans_id`→server). Two body fixes found live: the field is **`trans_id`** (not
  `transaction_id`, `ConstantsAndKeys.TRANSACTION_ID`) and **`biometryType` must be `FingerPrint`/
  `FaceId`** (not "none"); production facetID `android:apk-key-hash:muRYuiBpncE8ZM8xtR1YCL029Vs`
  (genuine CN=T-Mobile v3 signer) wired in. Final wall: `bas/v3/reg/init` → HTTP 400
  `biometrics_server_init_reg_error`, `nok_nok_status_code: 4408`, **stable across facetID +
  biometryType variants** ⇒ not our bytes but a NokNok-MFAS server precondition. Leading
  hypothesis (error name + the `UserInfo.f()` bio-enabled guard in `bas/i.java`): **the account/
  session must already have biometric sign-in enabled in T-Life**. **Next (no more blind iteration):**
  enable Face/Fingerprint sign-in in T-Life on the phone, bio-login once, capture a fresh sso from
  THAT session, re-run `--init-only`. If still 4408 with bio on → lead closed (bas needs the native
  bio bridge, like eui). App-host relay stays the shipped data path.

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

> **CORRECTION (2026-12-29) — full analysis of today's capture `cap/flows-2026-12-29.mitm`
> reopens this.** The eui SMS-OTP login is **more reproducible than the above says**, and
> there is **no `ivs/v1/meta`** in it (that is states ID-verification, unrelated). Findings:
> (1) **The resume binding = `deviceStateManagementId`.** The password `ras/v3/token`
> response's `web_view_url` already carries both `deviceStateManagementId` and `iamSessionId`;
> `eui/v1/initSession` sends that dsmId and gets the SAME `iamSessionId` back — session is
> created at the password step and resumed via dsmId. `isTrustedDevice:false` still resumes.
> (2) Our earlier headless `initSession` fell to `chooseAuth` because it was **missing fields**
> we now have: `flow:"actions"`, `flowIndicator:"login"`, `requirePin:true`, `fpClient`,
> `dasTrackingId` (=`"das-"+`trans_id), + a fresh dsmId. (3) **Akamai does NOT gate the eui
> API**: `initSession`/`sendOtp`/`verifyOtp`/`ams/v1/sdk-form-submit` all send **cookie `PKC`
> only, never `_abck`** (Akamai only sets `_abck`; it isn't required back). (4) Exact shapes
> captured for all four calls; `verifyOtp`→`{accessToken,tmobileid,…}`, `sdk-form-submit`
> (3.9 KB)→302 `localhost?access_token={sso}`. **The ONE open unknown:** the `PKC` cookie —
> a 3662-char CryptoJS `Salted__` AES blob, present on the first request, never `Set-Cookie`'d
> (native/webview bootstrap state). If the eui API does not actually validate `PKC` (or it is
> client-derivable), the headless SMS login is **open** with our brass DAT. Next: re-run the
> headless login with the now-known initSession fields, first WITHOUT `PKC`, to test whether
> `PKC` is required. Full detail in the session handoff note.
>
> **LIVE TEST RESULT (2026-12-29, password only).** Our `ras/v3/token` password step works
> headlessly with our DAT and its `web_view_url` carries our own `deviceStateManagementId` +
> `iamSessionId`. But `eui/v1/initSession` with our dsmId: **without `PKC` → HTTP 200 `action:
> chooseAuth`** (a fresh web login, not a resume); **with the other phone's captured `PKC` →
> HTTP 401**. So the resume is **gated by a session-valid `PKC`**, which is both required and
> session-bound. The whole headless login is reproduced EXCEPT generating a session-valid `PKC`
> — the native CryptoJS `Salted__` cookie set after the password step, before the webview, whose
> generator is not in the decompiled Java or the server JS. **That PKC generation is now the single
> precise blocker.** Next: static RE of the native PKC derivation (CryptoJS AES passphrase +
> plaintext, likely wrapping clientPubKey/session), or Frida (packer-blocked before). Harness:
> `eui_initsession_probe.py` (secret workspace).
>
> **PKC DECODED (2026-12-29) — mostly forgeable.** A cold-launch capture let us decode PKC. It is a
> URL-encoded, per-session, **comma-separated composite session cookie** the account web app builds;
> its CryptoJS parts decrypt with the **static passphrase `"lets avoid this problem again"`** (OpenSSL
> `Salted__`, MD5 KDF, AES-256-CBC). Fields: `part0`=AES(**our clientPubKey**, pass); `SDK_VERSION`
> `=11.21.5`; `EORGN=EAST`; `IAM_SESSION_ID`, `sessionJWT`, `iamSessionIdExpiryDateInUtc` (all from
> OUR password step); `userEnteredInput`=AES(`{"msisdn":…}`, pass); `clientVerified` (98 opaque bytes —
> unknown derivation); `MP_LANG/APP_VERSION/transId/deviceInfo`; and the **Akamai** `_abck/ak_bmsc/bm_sz`.
> So PKC is reproducible from values we already have EXCEPT (1) `clientVerified` and (2) the embedded
> Akamai cookies. **Next: forge a PKC with our session values (reusing captured `clientVerified` +
> Akamai verbatim) and re-run `initSession`** — 200+resume ⇒ login OPEN; 401 ⇒ that field is the wall.
> Passphrase + field order recorded in the handoff note.
>
> **FORGED-PKC LIVE TEST (2026-12-29) → `clientVerified` is the single wall.** Forged a PKC for our
> own session (part0=AES(our pubkey), IAM_SESSION_ID/sessionJWT/expiry = ours, userEnteredInput=AES(our
> msisdn), fresh transId/deviceInfo; `clientVerified` + Akamai reused verbatim). `eui/v1/initSession`
> with it → **HTTP 401**. PKC IS server-validated (no PKC → chooseAuth; invalid PKC → 401). Every field
> is reproduced EXCEPT **`clientVerified`** — a 98-byte session/device-bound token that is NOT in the app
> (Java/smali/native), NOT in the sap/v2 SPA JS, and NEVER on the wire (no req/resp carries it). It is
> computed only inside PKC by account.t-mobile.com's **main login SPA** (a bundle not captured even on a
> cold launch), so it cannot be reproduced from what we have. ⇒ the entire headless eui login is
> reproduced with our DAT except this one server-validated proof. **This is the precise, isolated wall;
> app-host relay stays the shipped data path.** Options: capture the main SPA that builds clientVerified;
> toggle-tests; or accept the wall. Harnesses `eui_initsession_probe.py` + `eui_forge_probe.py`.
>
> **RESOLVED (2026-12-29) — `clientVerified` is minted by an Akamai+reCAPTCHA-gated IAM web SDK;
> irreducible wall.** Loaded the account.t-mobile.com/signin SPA in the browser (no creds) + searched
> the app: the NATIVE app only WATCHES cookies + injects an `IAMAgent` JS bridge (it does NOT build
> PKC). The signin SPA shares the same CryptoJS passphrase (`"lets avoid this problem again"`) +
> `getClientPublicKey`/`aesEncrypt`, but the PKC composite labels (`clientVerified`/`EORGN`/
> `userEnteredInput`) are in NO captured/fetched bundle. ⇒ PKC is assembled by a T-Mobile **IAM session
> SDK (`SDK_VERSION 11.21.5`, `IAMAgent`)** that runs only inside a completed web-auth session, behind
> Akamai (`_abck`) and **reCAPTCHA enterprise**. So `clientVerified` is a session/device-bound client
> attestation from that SDK, server-validated (forged PKC → 401), and not reachable/reproducible
> headlessly — by design. The whole headless eui login is reconstructed with our brass DAT EXCEPT this
> one attestation. **Final: this is the irreducible wall; app-host relay stays the shipped DATA path.**

### 5e. Canonical launch → SyncUP dashboard sequence (from the cold-launch capture, 2026-12-29)

Full ordered trace of a real cold start through the vehicle dashboard (telemetry/analytics/static
assets dropped). Three channels: **ASDK** (native `brass.account.t-mobile.com`, DAT + DatPop headers,
no cookies), **okhttp** (the T-Life app gateway `t-life.t-mobile.com`, carries the minted id_token +
SyncUP PoP), **webview** (`account.t-mobile.com` eui/sap, the only cookie-bearing channel: PKC + Akamai).

- **Phase 0 — bootstrap (no identity):** DAT was REUSED (no `dat/v2/initRegistration|token` this run;
  the 8-day DAT persists a cold start). okhttp fetches app config/flags: `cms/cdn/v1/appStartupConfig`
  (force-update/maintenance/versions, CDN/S3, unauth), `digital-bff/common/eligibility/v1/features`,
  `sales/engagement/v1/contextual-offers/search`, `home/satellitecoverage/v2/coverage`. The ASDK tries
  **`AKAProtocolChallengeTask`** (EAP-AKA SIM auth) and it **FAILS** on the SIM-less donor ("no valid
  SIM with carrier privileges," reported via `sdkq/v1/reporting`) → forces the web login. Akamai
  `_abck/ak_bmsc/bm_sz` get seeded for `.t-mobile.com` via `www.t-mobile.com/self-service-content/authValues.json`.
- **Phase 1 — password (ASDK):** `POST brass/ras/v3/token` (password grant, DAT-bearer + long DatPop)
  → 200 MFA challenge: `web_view_url` carrying `deviceStateManagementId` + `iamSessionId` + `trans_id`
  (session created, bound to the DAT).
- **Phase 2 — web 2FA (webview, account.t-mobile.com):** `GET sap/v2/actions` (IAM SPA; PKC present) →
  `POST adn/guest-auth/.../guest/v1/tokens` (SIDWeb guest token) → `POST eui/v1/initSession` (resumes
  the brass session via deviceStateManagementId; **gated by the session-bound PKC/clientVerified**) →
  `POST eui/v1/sendOtp` (SMS) → `POST eui/v1/verifyOtp` (RSA PIN → accessToken) → `POST ams/v1/sdk-form-submit`
  → 302 `localhost?access_token={sso}`.
- **Phase 3 — mint + profile (ASDK + okhttp):** `POST brass/ras/v3/token` (sso exchange, long DatPop) →
  **1-hour id_token** with `tt=id_token`, **`amr=[password,sms_temp_pin]`**, `cnf`=device key. **NO
  `ivs/v1/meta`, NO `nas/v1/app/auth` (swk) anywhere.** Then `ras/v3/getProfile` + okhttp
  `launch/v1/universalId`, `profile/auth/fetch/profile/userProfile`, `profile/v2/fetch/profile`,
  `digital-bff/.../account-details` → yields the **`x-kyobi-participantkey`**.
- **Phase 4 — SyncUP data (okhttp/kyobi):** `POST syncup/v3/auth/devices/push/register/device` (400,
  non-fatal) → `POST syncup/v3/auth/signalr/negotiate` (live channel) → **`POST syncup/v3/auth/fetch/dashboard`
  → 200** (the vehicle data), then a repeating refresh loop (re-negotiate + fetch/dashboard + product-name).
  The dashboard call is authed by: `authorization` = the **base login id_token** (amr password+sms_temp_pin,
  cnf-bound — NOT swk), `x-auth-originator`, `session-id` = the ras/v3/token `session_number`,
  **`x-kyobi-participantkey`**, and `x-authorization` = the **SyncUP-API PoP** (ehts
  `Syncup-Product;service-transaction-id;activity-id;…;http-method;…;body`).

**Two load-bearing facts this trace proves:** (1) **swk is OPTIONAL** — a completed-login base id_token
(amr=[password,sms_temp_pin]) polls `fetch/dashboard` with no `nas/v1/app/auth`; (2) the integration
already reproduces every arrow — DAT → password → sso → base id_token → participantKey → SyncUP PoP →
dashboard — EXCEPT Phase 2's webview resume (the PKC/clientVerified wall, §5d). AKA (Phase 0) is the
SIM-only shortcut that skips Phase 2 on a real-SIM phone.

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
| `relay_client.py` | **App-host relay** consumer (`AUTH_TLIFE_RELAY`): `TLifeRelayClient` (`data`/`token`/`auto` strategies), `RelayAuthManager` (feeds `TLifeApiClient` the relayed swk token + session), token/dashboard/health fetch helpers. HA-free leaf. See [`APPHOST_RELAY.md`](APPHOST_RELAY.md) |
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

> **LIVE FINDING 2026-12-28 (donor-phone capture) — `swk` is OPTIONAL for the DRIVE
> data path, not required.** A fresh real-app login on the donor phone (same build
> 12.6.1/164849, owner's account) polled `POST syncup/v3/auth/fetch/dashboard` → **200**
> with the **base** id_token (`amr=[password, sms_temp_pin]`, `token_type=id_token`,
> `cnf`-bound) and made **no `nas/v1/app/auth` call at all**. The original capture
> (`cap/flows.mitm`) *did* do the nas upgrade and used an `amr=[…, swk]` token — so both
> an swk and a non-swk id_token are accepted on the dashboard (both 200). ⇒ The "rejects
> 401 without swk" claim below is **contradicted**: the swk upgrade is conditional
> (device-trust / feature-gated), not a hard gate for DRIVE telemetry. The
> `async_nas_app_auth` machinery stays (valid when the app *does* swk, harmless
> otherwise), but a completed-login base id_token appears sufficient. **Lead for the
> headless path:** if a headless-minted id_token carries `amr=[password, sms_temp_pin]`,
> it may poll the dashboard directly — worth a dedicated live test (the swk/entitlement
> wall in §9 may not actually block DRIVE data). The app-host relay captures whichever
> token the app currently uses, so it is unaffected either way.
>
> **The real hard wall is the PoP↔`cnf` binding (also live 2026-12-28).** Replaying the
> dashboard call with the relayed (app-`cnf`-bound) token but an **HA-signed** PoP returns
> `400 "PoP token is either invalid or has expired"` — the gateway verifies the PoP
> signature against the token's `cnf`, which is the app's in-keystore key. So HA can never
> sign a valid PoP for a relayed token: the relay's **`data`** strategy (serve the app's
> own signed-and-cached dashboard) is the only viable one; the **`token`** strategy is
> dead. This same binding is why phone-free DATA is likely still blocked even though `swk`
> isn't required — a headless-minted id_token is `cnf`-bound to HA's key, but the *mint*
> works, so the open question is only whether a headless base id_token's PoP (HA's key,
> matching its own `cnf`) is accepted; worth the dedicated test noted above.
>
> **LEAD TESTED 2026-12-29 — phone-free data is still BLOCKED (DAT-entitlement gate).**
> Ran the full headless path against the live gateway with a fresh captured `sso`
> (donor re-login, blocked so the `sso` stayed unconsumed): self-provisioned HA DAT →
> minted a base id_token (correct `amr=[password, sms_temp_pin]`, HA-key `cnf`) → polled
> `profile/v2/fetch/profile`. Result: **401** (not the relayed-token `400 "PoP invalid"`).
> The 400→401 shift is decisive: HA's own-key PoP now **validates** (bind-check passes),
> but the **token is rejected at the authorization layer** — i.e. the data gateway
> enforces that the token's DAT completed the account's native login. Our self-provisioned
> DAT mints fine (lenient) but is **not entitled** for data. ⇒ `swk` optional did **not**
> open phone-free data; the real wall is the DAT-must-have-logged-in binding (§9 Q#4,
> prior sessions). The app-host relay remains the viable path (the app's DAT is entitled).

**The SyncUP gateway rejects (401) the raw `ras/v3/token` id_token.** The data calls use a
**device-key-attested** id_token whose `amr` includes **`swk`**, minted by a further call
that is **now implemented end-to-end** (`tlife_auth.async_nas_app_auth`), with every field
byte-verified against the 12.6.1 capture:

- `POST brass.account.t-mobile.com/nas/v1/app/auth`, authed by the **DAT** (not an
  id_token), `token-type-loa: loa0`, PoP = **SyncUP-API flavour** (base64url `edts`,
  `hash:"Base64"` — *not* the hex DatPop), `ehts` = `RAS_POP_EHTS` with `http-method` before
  `body` (`tlife_auth.NAS_POP_EHTS`, verified exact). Response
  `data.idTokens[0]["id_token.direct"]` is the `swk` token (`amrStatus.{swkr,swk}` ==
  `completed`).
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
- The integration's **data-layer** calls against the live API. Mint → session-id → profile
  bootstrap all run and PoP/ehts are byte-verified. The **`swk`-upgraded** id_token (§8b) is
  now **fully wired and offline-verified** (nas body keys match the capture exactly; the
  PS256 assertion, `cnf` binding, PoP ehts and ban/msisdn/sessionJWT sources are all
  byte-checked against `flows.mitm`), but has **not been exercised live** yet — the next
  live attempt needs a fresh verified sso session (§5/#1–2) and a non-throttled brass
  window. Running `nas/v1/app/auth` live + confirming the dashboard returns the vehicle is
  the remaining verification.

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
   **The app-host relay (2026-12-28) is C productised, and PROVEN LIVE:** a donor phone
   (TCL T807W) runs the app and a local relay serves its decoded dashboard to HA
   (`AUTH_TLIFE_RELAY`); the integration's `map_dashboard` produced the real vehicle via the
   **`data`** strategy. The PoP↔`cnf` question is **answered: the gateway bind-checks** (an
   HA-signed PoP → `400 "PoP token invalid"`), so the `token` strategy is dead and `data` is
   the only one (and the default). Operational cost: `data` is only as fresh as the app's own
   polling, so the donor must keep the T-Life DRIVE screen foregrounded/awake. See
   [`APPHOST_RELAY.md`](APPHOST_RELAY.md).
3. **Reconcile the password endpoint** (§5c): app uses `ras/v3/token`+long PoP; integration
   uses `ras/v3/code`+4-header. Confirm whether HA must use `ras/v3/code`.
4. **(NEW 2026-12-29) Does the brass-native `bas/v3` NokNok-UAF path offer a phone-free
   steady-state login?** bas/v3 is FIDO UAF biometric device-auth (P-256, surrogate
   self-attestation → reproducible), but `reg` needs a completed-login sso and `auth` needs a
   prior reg, so it can't bootstrap the first login (that still needs eui SMS). **Candidate to
   test cheaply (1–2 brass calls):** `bas/v3/reg/init` with HA's DAT + an sso (eui-derived, or
   the pending password-grant sso) — does the server accept it and ask for a UAF assertion
   (→ build HA's own software surrogate authenticator, then `bas/v3/auth` for phone-free
   return logins bound to HA's DAT) or reject it (→ same wall). Open sub-question: does a
   bas-completed 2FA actually *entitle* the DAT for data.
   **PROBED LIVE 2026-12-29 → gate open.** HA's own fresh self-provisioned DAT + brass DatPop +
   a real eui-verified sso → `bas/v3/reg/init` = **HTTP 400 `Missing_Param: message`** (a NokNok
   handler error, not `401/403`): brass accepts HA's DAT+PoP on this endpoint; the eui↔brass
   data wall does not apply here. Still open: sso-bind (handler failed on the empty placeholder
   `message` before checking the sso) and whether a completed reg entitles the DAT.
   **AUTHENTICATOR BUILT 2026-12-29 (offline-verified):** `bas_uaf_authenticator.py` (pure-Python
   UAF v1.0 surrogate, P-256/BASIC_SURROGATE, AAID `4e4e#4013`) + `bas_reg_probe.py`
   (reg/init real envelope → decode UAF request → assertion → reg/finish[/code]); both self-tests
   pass. **Next (needs a fresh sso):** `bas_reg_probe.py --live --sso-file sso.json` — the live run
   decides the two real unknowns: does reg/init's policy accept our self-chosen surrogate AAID, and
   does a completed reg entitle the DAT for data. See the top `bas/v3` block.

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
| **Unpacked T-Life 10.1.2** (newer unpacked asdk) | `/media/sundar/…/tlife-work/tlife-10.1.2-from-device/` | **T-Life itself** (`com.tmobile.tuesdays` v10.1.2, pre-packer) pulled off a device + decompiled: `jadx/sources/` (Java), `apktool/` (smali + `assets/environment.json` with `Config.PROD.*` incl. the `bas/v3/*` auth endpoints), `apk/` (original), `README.md`, `DAT_ENTITLEMENT_FINDINGS.md`. **Not packed** — readable `bassdk`/`ras`/`datsdk`/`popsigning`. Preferred asdk reference (the standalone-drive tree above is older; 12.6.1 is packed). |
| **Decompiled 12.6.1 shell** + jadx tool + extracted packer | `/media/sundar/…/tlife-work/tlife-12.6.1-src/` (jadx Java of the clear dex), `…/tlife-work/tools/jadx-dist/` (jadx 1.5.7), `…/tlife-work/obleffycjl/` (extracted `obleffycjl.szip` + `libobleffycjl.so`) | 12.6.1 app shell decompiled (asdk packed/absent). Packer is XXTEA + self-encrypting `libobleffycjl.so` (static unpack = 2-layer RE). |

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
  real IMEI, VINs, GPS, app bundles, or raw captures. Analysis **and capture/relay**
  scripts (e.g. the app-host relay, which handles live tokens) live in the session
  scratchpad, not the repo. Structure and local paths only in committed docs.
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
| [`APPHOST_RELAY.md`](APPHOST_RELAY.md) | the app-host relay forward path: rationale, PoP↔`cnf` caveat, relay endpoint contract, donor-phone + HA setup |
| [`API_DISCOVERY.md`](API_DISCOVERY.md) | how to capture your own T-Life session and redact it (RE/developer toolkit) |
| [`../README.md`](../README.md) | user-facing install + entities |

**Private per-project memory** (not in the repo; maintainer's machine) seeds this file:
`~/.claude/projects/-media-sundar-…-syncup-drive/memory/` — `unpacked-asdk-sources`,
`tlife-login-flow`, `tlife-mint-probe-result`, `maintain-knowledge-base`, indexed by
`MEMORY.md`. Keep this doc in step when those change.
