# Capture Toolkit (T-Life / SyncUP DRIVE)

> Developer/RE guide for capturing **your own** T-Life session on **your own** device and
> account, and redacting it safely. This is how the backend in
> [`TLIFE_RECON_FINDINGS.md`](TLIFE_RECON_FINDINGS.md) and the crypto in
> [`TLIFE_SELFPROVISION_HANDOFF.md`](TLIFE_SELFPROVISION_HANDOFF.md) were reverse-
> engineered. It is **not** the Home Assistant setup path — setup is the self-guided flow
> in the [README](../README.md); you do not paste endpoints or profiles into the
> integration. Start at [`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md) for the overview.
>
> As of late 2026 T-Mobile publishes **no** public consumer API or OpenID discovery
> document for SyncUP DRIVE. This repo ships **zero** hardcoded or guessed T-Mobile URLs
> in captures; every endpoint used by the integration was observed in the owner's own
> session (see RECON).

Only capture traffic on devices and accounts you own. Keep captures local; never commit
`.har`, `.jsonl`, `.mitm`, or any profile with real values (all gitignored).

---

## Why capturing current T-Life needs a patched app

T-Life has **no certificate pinning**, but its Network Security Config trusts **system
CAs only** (targetSdk 34), so a user-installed mitm CA is untrusted and the app won't
open under a proxy on a non-rooted phone. The route that worked here (see RECON §4):
patch the 12.6.1 split APKs with an NSC swap to trust a user CA, re-sign all splits with
one key, install on the unrooted phone, trust the mitmproxy CA as a user cert, and proxy
over USB (`adb reverse` + `settings put global http_proxy …`). Login succeeded;
ThreatMetrix did not block the re-signed build. Decrypted flows contain **real tokens,
VIN, and GPS** — treat like passwords and keep them outside the repo.

---

## Option A — mitmproxy + `tools/mitm_syncup_capture.py` (auto-redacting)

```bash
pip install mitmproxy
mitmdump -s tools/mitm_syncup_capture.py \
  --set syncup_output=syncup_capture.jsonl \
  --set syncup_redact_pii=true
```

The addon filters T-Mobile / T-Life / SyncUP / MUNIC hosts and redacts `Authorization`,
`Cookie`/`Set-Cookie`, API keys, JWTs, refresh tokens, VINs, emails, phone numbers, and
rounds GPS, **before** writing JSONL. It also highlights discovered telemetry keys
(`battery`, `voltage`, `odometer`, `fuel`, `ignition`, `dtc`, `lat`/`lon`, MUNIC `MDI_*`).

> **Filter note:** confirm the host filter includes `t-life.t-mobile.com`,
> `brass.account.t-mobile.com`, `account.t-mobile.com`, and `*.service.signalr.net`
> (the SignalR push host) before capturing, so the login and push channels are recorded.

Inspect an existing capture without mitmproxy:
```bash
python3 tools/mitm_syncup_capture.py --summary syncup_capture.jsonl
```

To read a raw `flows.mitm` dump, use **system** `python3` with
`from mitmproxy.io import FlowReader` (a frida venv typically lacks mitmproxy).

## Option B — iOS (Proxyman / Charles) or Android (HTTP Toolkit)

Trust the proxy CA, enable SSL proxying for the T-Mobile / T-Life / SyncUP hosts, refresh
the SyncUP DRIVE screen (and open trip history + vehicle health), and export a **`.har`**.

---

## `tools/har_to_adapter.py` — rank & redact (analysis aid)

Pure Python 3.12 stdlib. Scores `.har`/`.jsonl` endpoints by telemetry keywords, infers
JSON-path field mappings (never `eval`), and writes a redacted `redacted_fixture.json`:

```bash
python3 tools/har_to_adapter.py syncup_capture.jsonl --rank-only
python3 tools/har_to_adapter.py syncup_capture.jsonl \
  --pick 0 --profile-out endpoint_profile.json --fixture-out redacted_fixture.json
```

The `endpoint_profile.json` / `sample_endpoint_profile.json` schema is a historical
analysis aid (and feeds the legacy `bearer`/`oauth2` client in `api.py`, which is tested
but **not** wired into the guided setup flow). The live integration resolves its endpoints
internally; you do not paste a profile into it.

## Offline self-tests

```bash
python3 tools/mitm_syncup_capture.py --self-test
python3 tools/har_to_adapter.py --self-test
```

---

## Seeding a session for the integration

The integration's real missing input is a **fresh verified `sso_session_id` + `user_id`**
(KB §5/§9), not an endpoint profile. The isolated way to test the id_token mint with such
a session — without re-hitting the throttled password/2FA flow — is
[`tools/mint_id_token_probe.py`](../tools/mint_id_token_probe.py):

```bash
python3 tools/mint_id_token_probe.py --generate-keys --session-file session.json
python3 tools/mint_id_token_probe.py --self-test     # offline, no network
```

It runs the integration's own `async_mint_id_token` (fresh RSA+DH keys → self-provisioned
DAT → `ras/v3/token` mint). Tokens/keys are redacted in its output by default.

---

## Before sharing any capture

- [ ] Remove all `Authorization`/`Cookie`/`Set-Cookie`/`X-Api-Key` headers.
- [ ] Remove `access_token`/`refresh_token`/`id_token`/`client_secret`/session & CSRF ids.
- [ ] Redact `vin`, `imei`, `iccid`, `msisdn`/phone, `email`, account/billing ids, address.
- [ ] Round or zero `latitude`/`longitude`.
- [ ] Revoke/rotate the proxy CA on the phone when done.
- [ ] Post only the `redacted_fixture.json` from `har_to_adapter.py`, visually checked.
