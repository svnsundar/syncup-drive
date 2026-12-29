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

**THE LINKAGE (how the eui flow stays bound to our DAT) — verified from the capture.** The eui
flow is not a separate login: `eui/v1/initSession` sends **`deviceStateManagementId` = the password
step's value** (read from the password `ras/v3/token` response's `web_view_url` query), and the
server returns **`iamSessionId` = that same password-step `sso_session_id`** — i.e. initSession
*resumes* the DAT-bound session the password step created, so MFA completes on it and the final
`sdk-form-submit` sso is bound to our DAT. (Capture: password `web_view_url`
`deviceStateManagementId=D, iamSessionId=S`; `eui/v1/initSession` req `deviceStateManagementId=D`
→ resp `iamSessionId=S`.) So the headless driver must run the password step with our DAT, parse
`deviceStateManagementId` + `trans_id` (→ `x-das-tracking-id = das-<trans_id>`) out of the returned
`web_view_url`, and pass that `deviceStateManagementId` into `async_eui_request_otp`. `loginHint` on
initSession is the account **msisdn** (10 digits).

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
**DONE 2026-12-28 — `sdk-form-submit` cracked (committed `9b84a01`) and the probe is WIRED
end-to-end; `--self-test` green; ready for the live run.** `tlife_login_probe.py`: `--start`
self-provisions the DAT → password `ras/v3/token` → parses `deviceStateManagementId`+`trans_id`
from the `web_view_url` → `async_guest_token` → `async_eui_request_otp` (initSession resumes the
DAT session via dsmId, sendOtp → SMS), persisting state (creds used once + deleted); `--finish
--otp <code>` → `async_eui_verify_otp` → `async_eui_sdk_form_submit` → verified sso →
`full_chain_from_material(provision=False)`. **Creds file now also needs `msisdn`** (10-digit
account phone) for the eui `loginHint`. The live run validates whether the final sso is DAT-bound
(the dsmId linkage should make it so) → swk `amrStatus` completed + dashboard. Phase A hits the
password endpoint (proven not to 408) and sends an SMS — run in one sitting with the owner's code.
**LIVE ATTEMPT 2026-12-28 — got further; new gap at the 2FA-method-selection step.** Validated
live end-to-end up to MFA: self-provision ✓, password `ras/v3/token` with our DAT ✓ (again, no
408), SIDWeb guest token ✓, and `eui/v1/initSession` reachable on **`account.t-mobile.com`** (the
first host bug — eui was wrongly sent to brass — is fixed; the probe now also saves state *before*
the eui calls so a failure there needs no new password login). BUT our `initSession` returns
**`action:"chooseAuth"`** with an `authMethods` list (string method names) + `serverPubKey` +
`capInput` — NOT the capture's direct `actions[].smsTempPinDetails[].phNumber` (= the `loginId`
handle). The capture skipped chooseAuth because that device was **trusted** (`isTrustedDevice` in
its initSession response); our fresh self-provisioned DAT session is not, so the server inserts a
method-selection step. `main-*.js` handles `action==="chooseAuth"` by routing to a `chooseAuthMethod`
page; selecting SMS then drives `sendOtp`. **Remaining RE (offline, from `main-*.js`): how the
chooseAuth branch reaches `sendOtp` and where `loginId` comes from there** (the direct-SMS path got
it from `smsTempPinDetails`; the chooseAuth path needs its own source — possibly a select-method
call, or `sendOtp` keyed by the chosen method without a handle). Then update `async_eui_request_otp`
to handle both branches and re-run phase A (password not throttled). Do not hammer `eui/v1/initSession`
live during RE — repeated calls began returning empty responses (session degradation).
**STRATEGIC FINDING 2026-12-28 — the chooseAuth branch is undocumented by our capture, and 2FA is
device-dynamic.** The capture contains ONLY the trusted-device direct path (`initSession → sendOtp →
verifyOtp`; no `/eui/v1/authenticate`, no `chooseAuth` response). `main-*.js` shows the branch is a
full Angular state machine: `action:"chooseAuth"`/`"chooseAuthentication"` → store `authMethods` +
`alternateAuthMethods` → `chooseAuthMethod` page → selecting a method proceeds (likely via
`/eui/v1/authenticate`) → `routeToOtpVerify`; method names vary (`msisdn_otp`, `email_otp_verify`,
`sms_temp_pin`, …), there are **two** `sendOtp`/`verifyOtp` request builders (login vs prospect;
`notificationType`/`channel` pulled from app storage set at selection), and the owner reports the
offered methods change by device and sometimes hide SMS behind an "other options" step. So a purely
**headless** "dynamic" re-implementation = reconstructing this whole variable flow from minified JS
with live-only validation (each variation costs a password login + an SMS) — brittle. **The robust
alternative is a browser-driven MFA hybrid:** do the password step headless (binds our DAT, yields
`deviceStateManagementId` + sso), then let T-Mobile's own signin web app run whatever 2FA it shows in
a real browser *resuming our DAT-bound session via that `deviceStateManagementId`*, and capture the
final `localhost?...` redirect → headless mint→swk→dashboard. The eui calls don't need our DAT/keys —
only the `deviceStateManagementId` linkage makes the final sso DAT-bound — so the browser may use its
own guest token/keys. Open risk for the hybrid: making the web app resume our `deviceStateManagementId`
session (the `ams/v1/token?...&deviceStateManagementId=…` entry currently cold-loads to
`defaultError` because its `appsdk.js` wants the native SDK bridge; needs RE of a non-SDK resume, or
injecting the session into the SPA's storage). Decision pending: headless reconstruction vs browser
hybrid.
**RESOLVED (negative) 2026-12-29 — route E closed; swk needs the NATIVE-app login, not any login.**
We built the ENTIRE eui web login headless and ran it live end to end with a shared device key K
(the brass DAT's `cnf` == the SIDWeb guest token's `cnf` == one key we generate): `initSession` →
`authenticate(password)` ✓ 200 → `sendOtp` ✓ 200 (SMS) → `verifyOtp` ✓ 200 (**2FA accepted**,
returns an `authorizationCode`). So the login wall itself is fully cracked for the web flow. BUT the
decisive test — a **direct `nas/v1/app/auth` call with the now-logged-in DAT-K** (swk authz is
DAT-based + body-independent per the isolated-nas triage) — **still returned `401 Security-1001`**.
⇒ **Completing a eui _web_ login with our shared-key DAT does NOT authorize that DAT for swk.** The
eui web login authorizes the web/guest session (MYTMO-scoped; `verifyOtp` returns an
`authorizationCode`, and the endpoint overrode our TWorld `clientId` to MYTMO), not our brass DAT.
swk authorization is conferred only by the **native app's** brass `ras/v3/token` password + its
native-SDK-bridged 2FA — which we proved (§above) is unreproducible externally. **Net: fully
phone-free swk is not achievable by any external route we can reach** (H = bridge blocked; E = login
works but doesn't authorize the DAT; D = donor+Frida blocked by the packer/detector). The phone-free
**mint** still works. **Remaining realistic option: (C) same-device data path** — let the phone's own
(natively-logged-in) DAT drive the SyncUP data poll; the headless mint stays phone-free. The full eui
web-login protocol is now documented and the primitives are in `tlife_auth.py` (committed), useful
reference even though E does not unlock swk.

The reverse-engineering achievement stands regardless: DAT self-provision, PoP (all flavors), the
id_token mint, the brass `ras/v3/token` password login, and the complete `eui/v1` web MFA (guest
token, RSA field encryption, initSession/authenticate/sendOtp/verifyOtp, sdk-form-submit) are all
reproduced headless and byte/behaviour-verified. The one thing outside reach is a server-side
entitlement: swk honors only a DAT that logged in through the native app.
**CORRECTION 2026-12-29 — "not reachable" was premature; one promising combination is UNTESTED.**
The brass→eui 2FA bridge is NOT `ams/v1/token` (there is NO `ams/v1/token` GET in the capture); it is
a **shared cookie**: brass sets `ak_bmsc` with `domain=.account.t-mobile.com`, so it is sent to the
eui host too, and the native app shares one cookie jar between its brass HTTP and its webview — that
is how the native eui `initSession` (carrying the brass `deviceStateManagementId`) resumed the brass
DAT session (returned the brass sso). Every attempt we made broke this: route H did the brass password
then eui in a **separate process / fresh jar** (no brass cookies); route E used eui `authenticate`
for the password (so there was **no brass DAT session** to resume). **We never ran: brass
`ras/v3/token` password (our DAT) → eui `initSession`/`sendOtp`/`verifyOtp` in ONE shared cookie jar
with the brass `deviceStateManagementId`.** That is route H's actual, never-executed premise (our DAT
completing a native-style password+2FA), using route E's now-working eui 2FA calls. **Test:** one jar
— brass password (DAT, sets `ak_bmsc`) → eui `initSession`(dsmId) [expect it to resume, returning the
brass sso + `validate_2nd_factor`, instead of `chooseAuth/["login"]`] → `sendOtp` → `verifyOtp` →
direct `nas/v1/app/auth` with that DAT. If `initSession` resumes, the brass DAT's 2FA completes and
swk may finally clear. Until this is run, phone-free swk is OPEN, not closed.
**RAN 2026-12-29 — hybrid FAILED; phone-free swk re-closed (now empirically).** The one-jar hybrid
(brass `ras/v3/token` password with our DAT [sets the shared `ak_bmsc`] → eui `initSession` with the
brass `deviceStateManagementId`, same `aiohttp` jar) **did NOT resume** the brass session: eui
`initSession` returned `chooseAuth / authMethods:["login"]`, `iamSessionId` null
(`RESUMED_BRASS_SESSION=False`), and `sendOtp` then 403 `invalid_api_access`. So the shared cookie +
dsmId are NOT the brass→eui bridge. Also ruled out: **`ivs/v1/meta` is unrelated** — its response is
`action:"identity_meta"` (the government-ID/selfie ID-verify fraud flow: jurisdictions, "take a photo
of your ID"), not the SMS-OTP bridge. What actually lets the native eui `initSession` resume the
brass session (observed in the capture: req dsmId=brass, resp iamSessionId=brass sso) is therefore
**internal to the native app/webview** (the only unreplicated steps are a 2nd brass `ras/v3/token`
after `ivs/v1/meta` and the app's own webview/session context) — i.e. the native-SDK bridge, which we
have shown repeatedly is not reproducible headlessly or in a plain browser. **Final: fully phone-free
swk is not reachable** by any external means available (H bridge = native-only; E = eui web login
doesn't authorize the brass DAT; the H+E shared-jar hybrid = eui won't resume the brass session;
D = donor+Frida blocked). Phone-free **mint** works. Realistic path for data: **(C) same-device** DAT.
**FORWARD PATH 2026-12-29 — "app-host helper" (productized route D; recommended).** Since the one
blocker is the native-SDK login/2FA bridge, the robust answer is to **let the real T-Life app perform
the login** and expose what the integration needs, instead of reproducing the bridge. Shape: a helper
that runs the real app — either a **physical donor Android phone** (owner has spares; most robust — it
passes Akamai + Play-Integrity/device-posture natively, which an emulator may not) or an Android
**emulator in a container** (redroid/docker-android; risk: the app ships ARM `.so` incl. the
`obleffycjl` packer, so x86 images need ARM translation, and `libfrida-detector`'s "device posture"
may reject an emulator) — plus a **capture/relay** layer (a local proxy with the user CA, mitmproxy-
style) that scrapes the app's live **swk `id_token`** + **`session-id`** (session_number) and serves
them over a tiny local API the HA integration polls. The integration already knows how to use those
(`TLifeApiClient` + `map_dashboard`); it just stops minting and instead reads the relayed token. Key
point: **no key extraction / Frida needed** — the DAT private key stays in the app's keystore; we only
relay the tokens the app itself mints, so swk is satisfied because the app's own native-logged-in DAT
did the login. Trade-offs: the app must stay logged in (DAT ~8 days; re-login rare, needs the owner's
SMS OTP then) and the helper is heavier than a pure integration; distribution differs (a Supervisor
**add-on** is HA-OS/Supervised only, vs this repo's HACS custom integration — so it'd be a companion
add-on, or a standalone service the integration points at). This cleanly reuses ALL the RE done here
(the app does auth; the integration does data) and is the most likely route to a working, mostly-
unattended phone-light setup. Recommended next investigation if the project continues past mint-only.
**DECISION: browser-driven hybrid (owner's call 2026-12-28).** Plan: headless password step (binds
our DAT, yields `deviceStateManagementId` + sso) → drive T-Mobile's own signin SPA in the built-in
browser to run whatever 2FA it shows, resuming our session → capture the `localhost?...` redirect →
headless mint→swk→dashboard. RE so far on the resume mechanism: `"defaultError"` and
`"deviceStateManagementId"` are **not** in `main-*.js`, so the `defaultError` is **server-generated**
— the `ams/v1/token` GET is rejected server-side and 302'd to `signin/v2?error=defaultError` before
the SPA runs (it is NOT the appsdk.js bridge error, which is only on the fallback page). The eui POSTs
resume via `deviceStateManagementId` in the **body** (no cookie) and worked headless, so the open
question is specifically what authorizes the `ams/v1/token` *resume* entry (a session cookie set
during the password step — the password response set only `ak_bmsc` Akamai — vs. something else).
This can't be resolved from static files; it needs ONE clean instrumented live cycle: headless
password → capture its `Set-Cookie`s → open `ams/v1/token` (and variants) in the browser with those
cookies injected, watching the network for whether the SPA renders the 2FA or the server
defaultErrors. Candidate fixes to try in that cycle: inject the password step's cookies into the
browser for `account.t-mobile.com`; try `display` values other than `sdk`; or load the SPA and drive
its eui calls (same-origin fetch) with our `deviceStateManagementId` directly. Needs the owner (creds
+ watching the browser + the SMS code) in one sitting.
**LIVE 2026-12-28 (2nd cycle) — the external 2FA bridge is BLOCKED; the 2FA needs the native SDK.**
Ran a fresh headless cycle (self-provision ✓, password `ras/v3/token` with our DAT ✓, SIDWeb guest
✓). Findings that close the external routes: (1) headless `eui/v1/initSession` on
`account.t-mobile.com` with our fresh `deviceStateManagementId` returns `action:"chooseAuth",
authMethods:["login"]` — i.e. it starts a **fresh web login wanting a password**, it does NOT resume
our brass DAT session. (2) Hitting `ams/v1/token?...&deviceStateManagementId=…&iamSessionId=…` to
bootstrap the account-host session returns **"Unauthorized"** headless and **`defaultError`** in a
real browser *even with a fresh session* — so it is NOT Akamai sensor; the resume simply can't be
driven by URL/cookie. (3) The brass login's own sequence is `ras/v3/token`(password) →
**`ivs/v1/meta`** (brass; carries `sessionJWT` + the DAT `cnf` + oauthParams) → `ras/v3/token` ×2 →
`getProfile`; the OTP itself happens in the **account.t-mobile.com eui webview**, so the brass
DAT-login and the account-host OTP are bridged **server-side, set up by the native asdk SDK** — a
bridge we cannot reproduce headlessly or in a plain browser. **Conclusion:** finishing our
self-provisioned DAT's login 2FA *externally* (headless or browser) is blocked; the 2FA requires the
native app's SDK bridge. Phone-free **mint** still works; only the swk/data path needs this login.
**Remaining options:** (D) donor-phone + Frida so the real app runs the native bridge using OUR DAT
key (hard — packer/detector, see Ruled-out); (C) accept **same-device** for the data path (the
phone's own DAT does the data poll — defeats phone-free for data but is known to work); or a
speculative (E) use ONE key for both the brass DAT (`dat/v2`) and the eui guest-token `cnf`, drive
the self-contained **eui web login** (B: initSession→authenticate(password)→2FA→verifyOtp→
sdk-form-submit) fully headless, then brass mint+swk with that DAT — betting the shared device key
bridges the eui login to swk (unproven; needs the dynamic chooseAuth headless after all).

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
