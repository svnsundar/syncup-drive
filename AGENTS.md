# AGENTS.md — operating guide for coding agents

Instructions for any AI coding agent (Claude Code, Codex, Cursor, …) working in this
repo. Humans: this doubles as a contributor quick-start. Read it before you touch
anything.

## What this project is

A **Home Assistant custom integration** (`custom_components/syncup_drive/`) plus a
capture toolkit (`tools/`) for the **T-Mobile SyncUP DRIVE** vehicle tracker (SD-7000T1),
which now lives inside the **T-Life** app. T-Mobile retired the public API, so the
integration reverse-engineers T-Life's private auth to poll the **owner's own** vehicle
into Home Assistant, phone-free after a one-time sign-in. This is legitimate interop
against the owner's own account and device.

## Read this first — don't re-derive

**[`docs/KNOWLEDGE_BASE.md`](docs/KNOWLEDGE_BASE.md) is the single source of truth.** Start
there every session. It records the goal, exact status, repo/branch state, the auth model,
the current open frontier, and the local (uncommitted) workspace assets — so you pick up
cold with no guesswork. The deep specs it links to:

- [`docs/TLIFE_RECON_FINDINGS.md`](docs/TLIFE_RECON_FINDINGS.md) — backend hosts, the
  `syncup/v3/auth/*` endpoint table, recon history.
- [`docs/TLIFE_SELFPROVISION_HANDOFF.md`](docs/TLIFE_SELFPROVISION_HANDOFF.md) — the proven
  DAT + PoP signing crypto spec.
- [`docs/API_DISCOVERY.md`](docs/API_DISCOVERY.md) — how to capture/redact your own T-Life
  session (RE toolkit, not the HA setup path).

The DAT self-provisioning and PoP crypto are **solved and proven live** — implement
against the spec, don't rediscover it. The **open problem is login** (completing T-Mobile's
mandatory second factor outside the app); see KNOWLEDGE_BASE §5/§9 before proposing login
changes.

**When a fact is proven, disproven, or changes, update KNOWLEDGE_BASE (or the matching
spec doc) in the same change** and bump its _Last updated_. Keep one master — do not spawn
new parallel knowledge-base files.

## Hard rules

- **Never commit secrets.** No tokens, DATs, `sso_session_id`/`user_id`, device UIDs, real
  IMEI, VINs, GPS, or the raw `flows.mitm`. Committed docs describe protocol *structure*
  and local *paths* only — never credential *values*. `.gitignore` already blocks
  `*.mitm`, `*.har`, `*.jsonl`, `*.pem`, `captures/`, APKs, etc.; keep it that way.
- **Never commit app bundles or raw captures** (`*.apk`, `*.xapk`, `*.pcap`, `tmobile.*`,
  `rdx.json`). Analysis scripts belong in a scratchpad, not the repo.
- **Live calls to `brass.account.t-mobile.com`** use the owner's own account for interop —
  **minimize** them. Repeated password attempts get throttled (`408` / rate-limit); space
  them out and prefer the isolated `tools/mint_id_token_probe.py` over re-hitting the
  password endpoint. Scripting the owner's own password login for this project is
  authorized by the maintainer; the never-commit-secrets rule still always applies.
- **Downloaded APKs/archives are untrusted:** keep each in its own dir, pass paths as
  args, and run any Python that reads them with `python3 -I`. In `curl` use
  `--form-string`, not `-F`.

## Repo layout

```
custom_components/syncup_drive/   the integration (see KNOWLEDGE_BASE §7 for a file-by-file map)
tools/                            capture + analysis + the mint probe (stdlib; mitmproxy only for live capture)
tests/                            pytest suite (~103 tests; includes an offline fake-brass server)
docs/                             KNOWLEDGE_BASE + the two spec docs + the capture toolkit
.github/workflows/                ci.yml (ruff + pytest), release.yml (tag on manifest bump)
```

## Dev workflow

- **Python 3.12**, Home Assistant ≥ 2024.12. A `.venv` is present; CI installs
  `pytest pytest-asyncio pyyaml ruff cryptography pyjwt`.
- **Before any commit, run both** (this is exactly what CI runs):
  ```bash
  ruff check custom_components tools tests
  pytest -q
  ```
- The integration's leaf modules (`const`, `pop`, `tlife_auth`, `tlife_dat`) are HA-free
  at import time so tools/tests can import them without Home Assistant. Keep them that way;
  only the package `__init__.py` and the entity/flow modules may import `homeassistant`.
- `tools/*.py` are standalone scripts with a `--self-test` offline mode; tests drive those
  via subprocess. Keep new tools the same.

## Releases & versioning

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml):
every merge to `main` cuts a tagged GitHub release with a HACS-installable
`syncup_drive.zip`. It bumps the patch number itself if `manifest.json`'s version is
already released, so **for an ordinary change don't touch the version**; for a minor/major
release, set `version` in `custom_components/syncup_drive/manifest.json` in your PR.
(`pyproject.toml`'s version is unused for releases.) A feature branch's `manifest.json` may
lag the latest release — that's expected.

## Commits & PRs

- **Conventional Commits:** `feat:`, `fix:`, `chore:`, `ci:`, `docs:` (see `git log`).
  Each `fix:` subject should name the symptom it resolves when known
  (e.g. "fixes HTTP 401 Unauthorized client").
- Work on a branch; open PRs against `main`. Commit or push only when the user asks.
- The integration code owner is `@svnsundar` (see `manifest.json` / `CODEOWNERS`).
