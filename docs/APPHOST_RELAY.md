# App-host relay (forward path) — owner guide

> **Last updated:** 2026-12-28.
>
> This is the **app-host helper** forward path from
> [`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md) §9. It sidesteps the `swk` login wall: the
> real T-Life app on a donor phone performs the native-SDK 2FA login and mints the
> `swk`-attested id_token the SyncUP data gateway requires; a small **local relay**
> scrapes those live credentials (and the app's own decoded dashboard) and serves them
> to Home Assistant, which does the vehicle poll.

## Why this shape (established — do not re-test)

`nas/v1/app/auth` (`swk`) is a DAT entitlement gate that authorises **only** a DAT that
completed a login through the native app's SDK-bridged 2FA. Every external route to
authorise HA's own self-provisioned DAT was live-tested and failed (headless
password+browser MFA, the `eui` web login even with a shared device key, the brass+`eui`
shared-cookie hybrid, and donor+Frida). The phone-free **id_token mint** works; only the
`swk`/data path needs the real app. So: let the app mint the tokens and relay them — **no
key extraction** (the device private key stays in the app's keystore).

## The PoP↔`cnf` caveat (why there are two strategies)

Every SyncUP data call carries a per-request **PoP** (`x-authorization`) signed by the
RSA key the `swk` id_token is `cnf`-bound to. The relayed `swk` token is bound to the
**app's** in-keystore key, which HA does not have. So whether HA can sign a valid PoP for
its **own** polls depends on whether the gateway enforces that binding on data calls —
**unproven** (the data layer has never been exercised live). The relay therefore offers
two consumer strategies, and the live donor-phone test decides the winner:

| Strategy | How HA gets vehicle data | Needs the app's key? | Freshness |
|---|---|---|---|
| `data` | Maps the relay's cached copy of the **app's own** `fetch/dashboard` response | No — always valid | As fresh as the app's own polling |
| `token` | Fetches the live `swk` token + `session-id` and does the normal dashboard poll, signing the PoP with **HA's own** key | No, but **fails if the gateway bind-checks PoP↔`cnf`** | Fresh on demand |
| `auto` (default) | Tries `data`; falls back to `token` when the cache is empty | — | — |

Start with `auto`. If the `token` poll returns 401/403 on the dashboard, the gateway is
bind-checking and only `data` can work; pin the strategy to `data`.

## Distribution choice

**Standalone local service**, not a HA Supervisor add-on. The relay must co-locate with
`mitmproxy` and the donor phone's proxy (a true add-on only runs on HA OS/Supervised),
and — because it handles live tokens — it must never be committed. The integration
points at it over HTTP via a configurable URL. The relay script lives in a scratchpad /
the owner's `tlife-work` dir, never in the repo (see
[`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md) §10–§11).

## Relay endpoint contract

Localhost HTTP, consumed by `custom_components/syncup_drive/relay_client.py`:

| Method / path | Returns | Notes |
|---|---|---|
| `GET /health` | `{"status":"ok","has_token":bool,"has_dashboard":bool,…}` | Unauthenticated; HA probes it at setup |
| `GET /tokens` | `{"swk_id_token","session_id","participant_key","kyobi_device_id","user_id","captured_at"}` | `404` until the app has minted a token |
| `GET /vehicles` | the latest raw `fetch/dashboard` payload (`{"data":{"syncupResponse":{…}}}`) | `404` until the app has polled |

If `SYNCUP_RELAY_TOKEN` is set, every call except `/health` must carry it as
`x-relay-token` (HA sends the configured **relay shared secret**). HA treats a missing
token / dashboard (`404`) and an unreachable relay as a **transient update failure**, not
an auth failure, so it never triggers a (wrong) T-Mobile re-login — the fix is on the
phone, not in HA.

## Running the relay (v1 — physical donor phone)

1. **Donor phone setup** (mirror the daily-driver capture rig from
   [`KNOWLEDGE_BASE.md`](KNOWLEDGE_BASE.md) §9/§10): install the apk-mitm-patched T-Life
   12.6.1 build (NSC trusts a user CA), trust this host's mitmproxy CA, and point the
   phone's proxy at this host. The owner signs in **once per DAT period (~8 days)**;
   SMS-OTP only on those rare re-logins.
2. **Start the relay** next to mitmproxy on this host:
   ```bash
   SYNCUP_RELAY_TOKEN=choose-a-secret mitmdump -s /path/to/syncup_relay.py
   ```
   It serves `http://<host>:8787` (override with `SYNCUP_RELAY_HOST`/`SYNCUP_RELAY_PORT`)
   and scrapes the app's live `swk` token + `session-id` off the SyncUP data calls and
   caches the dashboard. Tokens stay in memory and are never logged or written to disk.
   Offline check without the phone: `python3 syncup_relay.py --self-test`.
3. **Open/refresh T-Life on the phone** so it mints a token and fetches the dashboard
   (`GET /health` then shows `has_token`/`has_dashboard` true).

## Home Assistant setup

Add the integration; on the setup screen leave the credential/captured-session fields
blank and fill **App-host relay URL** (e.g. `http://<relay-host>:8787`), pick a strategy,
and enter the shared secret if you set one. HA confirms the relay is reachable, generates
its own device key (used only for the `token` strategy's PoP), and starts polling. No
T-Mobile password or session is stored for this mode. It is auth mode
`AUTH_TLIFE_RELAY`; the existing mint-based modes are untouched.

## ARM/attestation note (for the later emulator variant)

v1 is the **physical phone**, which avoids T-Life's native-lib device-posture checks
(the `obleffycjl` packer and `libfrida-detector.so`). Validate the ARM/attestation
question before attempting any emulator variant — prove v1 on the phone first.
