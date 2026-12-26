# T-Life `asdk` self-provisioning — reverse-engineering handoff

**Mission:** Reverse the `com.tmobile.asdk` device-registration crypto so the Home Assistant
SyncUP DRIVE integration can self-provision its **own** device key end-to-end — **no phone,
no Frida, ever**. If this succeeds, setup becomes: HA generates a keypair, registers it, mints
its own DAT + id_tokens, and polls forever.

> Everything below is already established — do **not** re-derive it. Start at "What to reverse".
> Treat `flows.mitm`, tokens, VINs and GPS as secret; never commit them. Live calls to
> `brass.account.t-mobile.com` use the owner's own T-Mobile account for interoperability —
> allowed, but minimize them and never script the T-Mobile ID password login.

---

## The auth model (fully mapped)

SyncUP DRIVE lives in T-Life (`com.tmobile.tuesdays` 12.6.1), backend
`https://t-life.t-mobile.com/syncup/v3/auth/*` (SignalR push via
`prdsupcu0signalrproc0.service.signalr.net`). Identity is T-Mobile ID on
`brass.account.t-mobile.com`. **No cert pinning.**

Token hierarchy (decoded from the capture):

| Token | aud | TTL | cnf-bound | Role |
|---|---|---|---|---|
| **DAT** (`Device_Details`) | TWorldDAT | **8 days** | yes (RSA) | device credential; `token_type=dat` |
| **id_token** (`id_tokens[0]["id_token.direct"]`) | TWorld | **1 hour** | yes (RSA) | **what the SyncUP API uses as `authorization`** |
| access_token | TWorld | 1 hour | no | brass profile calls only (NOT the API) |
| sso_session_id | — | ~1 h, **rolls each refresh** | — | session handle |

Every SyncUP API request carries three headers:
`authorization` = the 1-hour **id_token**, `x-auth-originator` = same, `x-authorization` = a
per-request **PoP** JWT, plus `x-subscription-key`.

**PoP (already reversed, validated 48/48 against the capture):** RS256, header
`{typ:"JWT", alg:"RS256", hash:"<Base64>"}`, claims `iat`, `exp` (~125 s), `ehts`, `edts`.
`ehts` = `;`-joined ordered header/field names, with synthetic `http-method` (upper verb) and
`uri` (path **incl. query**) appended; for POST a `body` field is included. `edts` =
`base64url(SHA256( concat of each ehts field's value, in order, no separator ))`. Implemented
in `custom_components/syncup_drive/pop.py` (`PopSigner`).

### Headless refresh chain (proven feasible; just needs a key we control)
1. **DAT renewal** — `POST dat/v2/token` with `{Device_Attributes, Device_PK, device, deviceDetails, iam:{client_id:"TWorld"}, trans_id}`. **No bearer, no PoP.** Returns the 8-day DAT. **PROVEN replayable**: resending the captured `Device_Attributes`+`Device_PK` with fresh `trans-id`/`timestamp` mints a fresh DAT (HTTP 200).
2. **id_token refresh** — `POST ras/v3/token` with `{client_id:"TWorld", sso_session_id, user_id, login_hint, web_session:true, device:{…}, response_selection:"id_token.direct", scope:"TMO_ID_profile extended_lines consent associated_lines openid role ban_roles", access_type:"offline", response_type:"code", approval_prompt:"auto", redirect_uri:"https://localhost", …}`, headers `authorization`=DAT, `x-auth-originator`=DAT, `x-authorization`=PoP. Returns `id_tokens[0]["id_token.direct"]` (the 1-h cnf id_token) and a rolled `sso_session_id`. (The repo's `tlife_auth.refresh_via_sso` mistakenly read `access_token`; the correct field is `id_tokens[0]["id_token.direct"]`.)
3. **API** — send that id_token + a PoP per call.

So the only thing standing between us and a phone-free integration is a **device key that the
server will cnf-bind** — i.e. passing registration with a key we generated.

---

## What to reverse (the actual blocker)

`POST dat/v2/initRegistration` body: `{Device_PK (b64), Algorithm:"AES-256-CBC", trans_id, iam:{client_id:"TWorld"}, device:{…}}`.
Headers include `trans-id`, `x-device-id`, `timestamp` (unix), `bundle-id:com.tmobile.tuesdays`,
`channel-id:TWorld`, `asdkreqid:TWorld`, `asdkenv:production`, `asdk-version:11.21.5`, `device-*`.
Response: `{DAT_PK (b64)}`.

**Findings about the keys:**
- Captured `Device_PK` decodes to **256 bytes starting `0x6f…`** — NOT a standard RSA modulus
  (top bit unset), NOT DER. `DAT_PK` is also 256 bytes.
- Registering an HA-generated **RSA** key (bare-modulus encoding, as `pop.py` currently does)
  fails: `HTTP 400 Gen_Secret_Error: "Error during generation of secret with given Device_PK …
  RangeError: Supplied key is invalid"`. The captured key registers fine (HTTP 200, idempotent).
- Conclusion: `Device_PK` is a **Diffie-Hellman public value** (256 B ⇒ 2048-bit MODP, likely
  RFC 3526 group 14, or a custom p/g). The server does DH(`Device_PK`, its own key) →
  **derives the AES-256-CBC key** used for `Device_Attributes`. `DAT_PK` is the server's DH public.
- The **RSA PoP key** (the one that ends up as DAT `device.cnf`, an RSA `-----BEGIN PUBLIC KEY-----`)
  is therefore almost certainly carried **inside** the encrypted `Device_Attributes`, not as `Device_PK`.

**Deliverables:**
1. The exact `Device_PK` encoding + the DH group params (p, g) and how the client picks its private `x`.
2. The KDF: DH shared secret (`DAT_PK^x mod p`) → AES-256 key + IV.
3. The `Device_Attributes` plaintext layout (fields + the embedded RSA public key) and the
   AES-256-CBC parameters (IV source, padding).
Then: generate an HA RSA keypair + DH keypair, build a valid `{Device_PK, Device_Attributes}`
pair, register, and confirm the minted DAT's `device.cnf` == HA's RSA public key.

---

## Strongest lead: find an UNPACKED copy of `asdk`

T-Life's dex is packed by **`obleffycjl`** (native loader `libobleffycjl.so`; it restores method
bodies at runtime, so static smali of app/asdk classes may be stubs, and smali edits get wiped).
`com.tmobile.asdk` is a **reusable T-Mobile SDK** shipped in many apps. The old **standalone
SyncUP DRIVE app** (`com.tmobile.drive` 2.0.0) and its `sync_up_mobile_sdk` had the PoP/signing
classes in **readable, unpacked** Kotlin (e.g. `StandAloneAuthApiService`, `LoginViewModel`,
`network/interceptor/...`). Reverse the DH + `Device_Attributes` crypto from an **unpacked**
`asdk` (that standalone app, an older T-Life without `obleffycjl`, or another T-Mobile app that
bundles `asdk`) rather than fighting the packer. The crypto may be Java/Kotlin (`javax.crypto`
`KeyAgreement "DH"`, `KeyPairGenerator`, `Cipher "AES/CBC/..."`) or in a native lib.

---

## Durable inputs on disk (persist across sessions)

- Captured decrypted flows: `/media/sundar/5AEF89230B4AE078/tlife-work/cap/flows.mitm`
  (read with **system** `python3` + `from mitmproxy.io import FlowReader`; the frida venv lacks mitmproxy)
- APK splits (native libs incl. `libobleffycjl.so`, `libfrida-detector.so`, `libTMXProfiling*` are in the arm64 split):
  `/media/sundar/5AEF89230B4AE078/tlife-work/fast/com.tmobile.tuesdays.apk`,
  `…/fast/config.arm64_v8a.apk`, `…/fast/config.xxhdpi.apk`
- Gadget/re-signed builds + keystore (`key.jks`, storepass `android`, cert sha256 `7a72b745…`):
  `/media/sundar/5AEF89230B4AE078/tlife-work/fast/final/` and `…/fast/objwork/`
- The XAPK: repo root `T-Life_12.6.1_APKPure.xapk`
- Prior recon write-up: `docs/TLIFE_RECON_FINDINGS.md`

## Re-run in the fresh session (was only in ephemeral scratchpad)
- `apktool d -r -f <base split> -o <out>` to get the smali tree. **Use ext4 (e.g. a scratchpad
  on `/`), not the exFAT data drive** — exFAT is case-insensitive and baksmali collides
  (`ClassFileNameHandler.createIfNeeded` crash). `/` had ~11 GB free; clear space if needed.
- frida venv (only if you end up needing dynamic analysis): `python3 -m venv … && pip install frida-tools objection`.

## Tooling: installed = `apktool` 3.0.2, `apksigner`, `zipalign`, `java` 21, system `python3` (has `mitmproxy`, `cryptography`). Missing = `patchelf`, `frida`/`objection` (pip-installable), `baksmali`/`smali` CLIs (apktool bundles the libs under `com.android.tools.smali.*` but no CLI `Main`).

## Anti-tamper to keep in mind (static RE avoids all of it)
`libobleffycjl.so` (DEX packer, restores methods), `libfrida-detector.so`
(`com.mobophiles…AndroidDevicePosture` — polling thread checks `/proc/self/maps`, `gum-js-loop`
thread, frida named pipe; reports "device posture" to the backend, does **not** hard-kill),
`libtoolChecker.so` (RootBeer), ThreatMetrix (`libTMXProfiling*`, `sdk.online-metrix.net`).
Re-signing alone was tolerated (login succeeded on a re-signed build). Prefer pure static RE so
none of this triggers.

## Suggested subagents (parallel)
1. **Locate asdk crypto** — grep the decompiled smali + an unpacked asdk for `KeyAgreement`,
   `DiffieHellman`/`"DH"`, `KeyPairGenerator`, `generateSecret`, `Device_PK`, `Device_Attributes`,
   `AES/CBC`, `getInstance("DH")`, and `com/tmobile/asdk/**` crypto classes; identify whether it's
   Java/Kotlin or native.
2. **DH params** — extract p/g and the `Device_PK`/`DAT_PK` encoding; validate the 2048-bit MODP hypothesis.
3. **`Device_Attributes` layout** — recover the plaintext field order, the embedded RSA pubkey
   encoding, and the AES-256-CBC key/IV derivation from the DH secret.

## Success criteria
Produce, from an HA-generated keypair, a `{Device_PK, Device_Attributes}` that `dat/v2/initRegistration`
+ `dat/v2/token` accept, yielding a DAT whose `device.cnf` equals HA's RSA public key — verified
live against `brass.account.t-mobile.com`. Then fix `pop.py`'s `Device_PK` encoding and
`tlife_auth.refresh_via_sso` (read `id_tokens[0]["id_token.direct"]`), and wire the self-provision
+ refresh into `custom_components/syncup_drive/`.

---

## ✅ RESULT — 2026-12-26: self-provisioning reversed and PROVEN LIVE

Done via the **"find an unpacked asdk"** lead: the standalone SyncUP DRIVE app
(`com.tmobile.drive` 1.11.0) was already decompiled to readable Java at
`…/Downloads/com.tmobile.drive.apk_Decompiler.com/sources/` and bundles the same
`com.tmobile.asdk` / `datsdk` / `popsigning` SDK as T-Life, **unpacked** (no `obleffycjl`).
No Frida, no dynamic analysis. A single live cycle against `brass.account.t-mobile.com`
with a freshly generated HA keypair returned **HTTP 200 / 200** and a DAT
(`aud=TWorldDAT`, `token_type=dat`, 8-day) whose `cnf` **and** `device.cnf` equal HA's
RSA public key. Success criterion met.

### The crypto (all three deliverables — now PROVEN, implemented in `tlife_dat.py`)
- **`Device_PK` encoding + DH group:** `Device_PK`/`DAT_PK` are Diffie-Hellman public
  values over **MODP Group 14 (RFC 3526, 2048-bit, g=2)** — confirmed byte-identical to
  `CryptoUtils.getMODP_GROUP14_P/G()`. Wire form is `NODE_JS_COMPATIBLE` =
  `base64(NO_WRAP)` of the *minimal even-length-hex* big-endian bytes of `Y` (not DER,
  not fixed 256-byte padding). The client's DH private `x` is the provider default (no
  fixed length `L`). `DAT_PK` is parsed **unsigned** (via hex). The server mints a fresh
  **ephemeral** DH public per `initRegistration` call.
- **KDF (there is none):** `KeyAgreement("DH").generateSecret()` → one 256-byte secret
  (left-padded to the modulus length by both Android BouncyCastle and Python
  `cryptography`). **AES-256 key = `secret[0:32]`, IV = `secret[32:48]`.** No SHA, no
  HKDF. The IV is *derived from the secret*, **not** prepended to the ciphertext.
- **`Device_Attributes` layout:** UTF-8 JSON **`{"Pop_Signing_Key": "<RSA public PEM>"}`**
  (msisdn/imei/imsi/FCM_ID are omitted without carrier privileges — the captured 496-byte
  blob = exactly this one field). `Pop_Signing_Key` is the X.509 SubjectPublicKeyInfo PEM
  (64-char lines, `\n`, **no** trailing newline). Encrypted **`AES/CBC/PKCS7Padding`**,
  then `base64(NO_WRAP)`. That RSA public key is the device PoP key; the server echoes it
  into the DAT `cnf`.
- **The two calls (`iam.client_id = "TWorld"` for T-Life):** `initRegistration`
  `{Device_PK, Algorithm:"AES-256-CBC", trans_id, iam, device}` → `{DAT_PK}`; then
  `dat/v2/token` `{Device_Attributes, Device_PK, device, deviceDetails, iam, trans_id}`
  (**same `trans_id` + `Device_PK`**) → `{Device_Details:<DAT JWT>, status:200}`. The DAT
  endpoints are unauthenticated — no bearer, no attestation blob.

### The refresh chain (headless, implemented)
- **id_token mint** (`ras/v3/token`): uses a **different PoP** (`DatPop`) than the SyncUP
  API — header `{typ,alg}` (no `hash`), ~1 h TTL, `ehts` ends
  `…;authorization;x-auth-originator;token-type-loa;body` (no `http-method`/`uri`), with the
  **DAT** as `authorization`/`x-auth-originator` and `token-type-loa: loa0`. The response's
  **`id_tokens[0]["id_token.direct"]`** (`aud=TWorld`, 1 h, cnf-bound) is the API credential
  — **not** the top-level `access_token` (no cnf). Confirmed from the capture.
- `sso_session_id` + `user_id` are seeded once from a user-completed T-Mobile ID login
  (never scripted); everything after is headless. DAT renews itself (self-provision) ~12 h
  before its 8-day expiry; id_token renews each ~1 h from the rolled `sso_session_id`.

### What changed in the integration
- **`tlife_dat.py`** (new): the proven DH/AES self-provision (`DeviceKeyMaterial`,
  `self_provision_dat`, encoders, body/header builders).
- **`pop.py`**: removed the wrong `Device_PK = RSA-modulus` path (`rsa_public_modulus_b64`,
  `device_pk`, `build_registration_body`, `register_device_key`); it is now purely the
  SyncUP API PoP signer, plus `PopSigner.public_pem()`.
- **`tlife_auth.py`**: `extract_id_token` reads `id_tokens[0]["id_token.direct"]`; added the
  `DatPop` signer (`build_dat_pop`, `RAS_POP_EHTS`) and `async_mint_id_token`.
- **`auth.py`**: `AUTH_TLIFE_POP` now self-provisions/renews the DAT and mints id_tokens
  headlessly (`_async_refresh_tlife_pop`) instead of raising on expiry.
- **`config_flow.py` / `__init__.py` / `coordinator.py` / `const.py`**: a phone-free
  self-provision config path (seed `sso_session_id` + `user_id`, keys auto-generated) and
  persistence of the rolled sso/DAT/token across restarts.
- Tests: `tests/test_tlife_dat.py` (incl. an offline *fake brass server* that does the real
  server-side DH + AES decrypt), plus `test_tlife_auth.py` / `test_pop.py` updates. 92 pass.

### Notes / residual risks
- The `ras/v3/token` id_token mint is implemented byte-faithfully from the capture but
  **not yet live-verified end-to-end** (needs a real user-seeded `sso_session_id`, which is
  never scripted here). The `initRegistration`+`dat/v2/token` DAT mint **is** live-proven.
- `cryptography` warns that finite-field DH is deprecated; the protocol mandates MODP g14,
  so this is unavoidable — pin to a `cryptography` that still ships FFDH if it is ever
  removed.
- Secrets hygiene preserved: `flows.mitm`/tokens/VIN/GPS were read only locally and never
  committed; analysis scripts live in the session scratchpad, not the repo.
