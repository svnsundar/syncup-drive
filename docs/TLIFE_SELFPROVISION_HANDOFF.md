# T-Life Crypto Spec — DAT Self-Provisioning & PoP Signing

> The reverse-engineered, **proven-live** cryptography that lets Home Assistant register
> its **own** device key and sign T-Life's requests — no phone, no Frida. This is the
> implementation reference for [`tlife_dat.py`](../custom_components/syncup_drive/tlife_dat.py),
> [`tlife_auth.py`](../custom_components/syncup_drive/tlife_auth.py) and
> [`pop.py`](../custom_components/syncup_drive/pop.py). For the overview/status see
> [`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md); for hosts/endpoints see
> [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md).
>
> **Status:** all three deliverables below are **proven live** against
> `brass.account.t-mobile.com` (a single cycle with HA-generated keys returned HTTP
> 200/200 and a DAT whose `cnf` == HA's RSA public key). **No secrets here** — mechanism
> only. **Last updated:** 2026-12-27.
>
> _How it was cracked:_ via the **unpacked** `com.tmobile.asdk` SDK in the decompiled
> standalone SyncUP DRIVE app (`com.tmobile.drive` 1.11.0), not by fighting T-Life's
> `obleffycjl` packer. Key sources: `popsigning/CryptoUtils.java`, `DHKeyPairHelper.java`,
> `RsaKeyPairHelper.java`, `datsdk/dat/tasks/GetDatFromNetworkTask.java` + `dat/s.java`,
> `InitDeviceDetailsTask.java` + `dat/n.java`/`dat/r.java` (paths in KB §10).

---

## 1. The two DAT calls (both unauthenticated — no bearer, no attestation blob)

`iam.client_id = "TWorld"` for T-Life.

1. `POST brass …/dat/v2/initRegistration`
   `{Device_PK, Algorithm:"AES-256-CBC", trans_id, iam, device}` → `{DAT_PK}`.
2. `POST brass …/dat/v2/token`
   `{Device_Attributes, Device_PK, device, deviceDetails, iam, trans_id}`
   (**same `trans_id` + `Device_PK` as step 1**) → `{Device_Details:<DAT JWT>, status:200}`.

App-shell headers on both (all forge-able; see `tlife_dat.dat_headers`): `trans-id`,
`x-device-id` (base64 of `urn:gsma:imei:<16 hex>` — a forge-able opaque handle, echoed
into the DAT `usn`), `timestamp`, `bundle-id:com.tmobile.tuesdays`, `channel-id:TWorld`,
`asdkreqid:TWorld`, `asdkenv:production`, `asdk-version:11.21.5`, `device-*`.

The DAT is `aud=TWorldDAT`, `token_type=dat`, ~8-day, `cnf`-bound (and `device.cnf`-bound)
to HA's RSA PoP public key.

---

## 2. `Device_PK` / `DAT_PK` are Diffie-Hellman, not RSA

- **MODP Group 14** (RFC 3526, 2048-bit, generator `g=2`) — byte-identical to the SDK's
  `CryptoUtils.getMODP_GROUP14_P/G()`.
- Wire form `NODE_JS_COMPATIBLE` = `base64(NO_WRAP)` of the **minimal even-length-hex**
  big-endian bytes of the DH public value `Y` — **not** DER, **not** fixed 256-byte
  padding. The client's DH private `x` uses the provider default (no fixed length `L`).
- `DAT_PK` is parsed **unsigned** (via hex). The server mints a fresh **ephemeral** DH
  public per `initRegistration` call.
- _Earlier dead end (resolved):_ encoding an HA RSA key as a bare modulus in `Device_PK`
  failed `400 Gen_Secret_Error`. `Device_PK` is DH; the RSA PoP key rides **inside** the
  encrypted `Device_Attributes`. The old `rsa_public_modulus_b64`/`build_registration_body`
  path was removed from `pop.py`.

## 3. Key derivation — there is no KDF

- `KeyAgreement("DH").generateSecret()` → one 256-byte shared secret (left-padded to the
  modulus length by both Android BouncyCastle and Python `cryptography`).
- **AES-256 key = `secret[0:32]`, IV = `secret[32:48]`.** No SHA, no HKDF. The IV is
  *derived from the secret*, **not** prepended to the ciphertext.

## 4. `Device_Attributes`

- Plaintext = UTF-8 JSON **`{"Pop_Signing_Key": "<RSA public PEM>"}`** (msisdn/imei/imsi/
  FCM_ID are omitted without carrier privileges — the captured blob is exactly this one
  field). The PEM is X.509 `SubjectPublicKeyInfo`, 64-char lines, `\n`, **no** trailing
  newline.
- Encrypted **`AES/CBC/PKCS7Padding`** with the key/IV from §3, then `base64(NO_WRAP)`.
- That RSA key is the device PoP key; the server echoes it into the DAT `cnf`.

---

## 5. PoP signing — two flavors (do not mix them)

Both are RS256 JWTs with claims `iat`, `exp`, `ehts`, `edts`, signed by the device RSA
PoP key. `ehts` is a `;`-joined ordered list of field names; `edts` is a digest of the
concatenation of each field's value in that order, no separator.

### 5a. brass **DatPop** — `ras/*` and `dat/*` calls (`tlife_auth.build_dat_pop`)
- JWT header `{typ, alg}` — **no `hash`**.
- **`edts = hex(sha256(concat))`** — lowercase hex, **not** base64url. _(Sending base64url
  here is the bug that produced `401 "Unauthorized client"`; recomputing a captured
  request's `edts` as hex reproduced the phone's signature exactly.)_
- ~1 h TTL. The DAT goes in `authorization`/`x-auth-originator`; `token-type-loa: loa0`.
- Two `ehts` sets are in play, and they are coupled to the endpoint (see KB §5c):
  - **4-header SDK `signPostWithPop`** (what the integration uses for `ras/v3/code`):
    signs exactly `content-type` (`application/json; charset=utf-8`) `;accept-language;
    x-device-id;authorization;body`.
    (`RAS_CODE_POP_EHTS`.)
  - **Long app-shell set** (what the captured app used for `ras/v3/token`, and what
    `async_mint_id_token` uses for the sso exchange): the ~30 app-shell headers +
    `authorization;x-auth-originator;token-type-loa;body`. (`RAS_POP_EHTS`.)

### 5b. SyncUP-API PoP — the `t-life.t-mobile.com/syncup/v3/auth/*` data calls (`pop.PopSigner`)
- JWT header `{typ, alg, hash:"Base64"}`.
- **`edts = base64url(sha256(concat))`.**
- ~125 s TTL. `ehts` = the app-identity headers (RECON §2) + synthetic `http-method` +
  `uri` (path incl. query); POST appends `body` (capture shows the dashboard POST signs
  `http-method;body` with **no** `uri` — see KB §8). Validated 48/48 against the capture.
  (Some brass calls — configService, ivs, nas — also use this base64url+`hash` flavor;
  the DatPop in §5a is specific to `ras`/`dat`.)

---

## 6. The id_token mint (the refresh after a session is seeded)

`POST ras/v3/token` with the sso body (`client_id:"TWorld"`, `sso_session_id`, `user_id`,
`login_hint`, `web_session:true`, snake_case `device` block, `response_selection:
"id_token.direct"`, the verbatim scope, `redirect_uri:"https://localhost"`, …), DatPop-
signed (§5a long set), DAT presented. Returns **`id_tokens[0]["id_token.direct"]`**
(`aud=TWorld`, ~1 h, `cnf`-bound to the presented DAT's key) + a rolled `sso_session_id`.

- Read `id_tokens[0]["id_token.direct"]`, **never** the top-level `access_token` (no `cnf`).
- The `ras/v3/token` `device` block is **snake_case** (`device_id`, `x_device_id`,
  `device_model`, `device_os`, `os_version`, `sdk_name`, `app_pkg_id`, …) — a different
  schema from the DAT endpoints' camelCase block. Sending camelCase → `401 "Unauthorized
  client"`.
- **Live status:** the request format is server-accepted (reached session evaluation);
  the only probe to reach it failed on a **stale** session, not on signing/body. A mint
  from a *fresh* session has not yet succeeded. See KB §9.

---

## 7. Residual notes

- `cryptography` warns that finite-field DH (FFDH) is deprecated; the protocol mandates
  MODP g14, so this is unavoidable — pin to a `cryptography` that still ships FFDH if it
  is ever removed. (`pyproject`/CI install `cryptography`; the warning is filtered in
  tests.)
- `tests/test_tlife_dat.py` includes an offline **fake brass server** that performs the
  real server-side DH + AES decrypt, so the whole self-provision round-trips without the
  network.
