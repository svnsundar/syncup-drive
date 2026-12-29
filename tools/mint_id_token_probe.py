#!/usr/bin/env python3
"""Isolated probe for the T-Life ``ras/v3/token`` id_token mint.

This confirms the *last* link in the sign-in chain — exchanging an already-verified
``(sso_session_id, user_id)`` for a 1-hour ``cnf``-bound id_token — **without** going
through the ``ras/v3/code`` password + ``validate_2nd_factor`` flow. That matters when
the account is being throttled: you can validate the mint in isolation instead of
burning more login/2FA attempts to reach :func:`async_step_mfa` in the config flow.

It performs no password login and triggers no MFA. The ``(sso_session_id, user_id)``
must come from a session *you* already verified as the account owner (e.g. the browser
redirect the integration already parses, or your own captured T-Life session), exactly
as the headless refresh in :mod:`custom_components.syncup_drive.tlife_auth` consumes it.
This is owner-side interop tooling for your own device/account — nothing here defeats a
second factor; it reuses a factor you already cleared.

Everything downstream of the DAT self-provision is reused verbatim from the integration
(:func:`async_mint_id_token`), so a green run here means the integration's own mint
works with these inputs.

Usage
-----
    # Material straight out of a Home Assistant config entry (the integration stores
    # the keys/DAT there). Copy the entry's "data" object — or the whole
    # .storage/core.config_entries file — into entry.json:
    python3 tools/mint_id_token_probe.py \
        --entry entry.json \
        --sso-session-id "<verified sso_session_id>" \
        --user-id "U-xxxxxxxx-..."

    # Or supply the device material explicitly:
    python3 tools/mint_id_token_probe.py \
        --rsa-key pop_private.pem --dh-key dh_private.pem \
        --dat-file dat.txt --device-id "<base64 x-device-id>" \
        --sso-session-id "<...>" --user-id "<...>"

    # Also exercise the DAT self-provision first (ignores any supplied DAT):
    python3 tools/mint_id_token_probe.py --entry entry.json \
        --sso-session-id "<...>" --user-id "<...>" --provision

    python3 tools/mint_id_token_probe.py --self-test   # offline, no network

A live probe needs ``aiohttp`` (plus ``cryptography`` and ``pyjwt``). By default the
id_token and session id are redacted (only the decoded ``exp`` / TTL and a short
fingerprint are shown); pass ``--show-token`` to print the raw id_token. Secrets
(private keys, the DAT) are never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_integration_modules() -> dict[str, Any]:
    """Import the HA-free integration modules the probe drives.

    Returns the modules needed for the id_token mint (``const``, ``tlife_auth``,
    ``tlife_dat``) and, for the full-chain (``--full``) mode, the data-layer modules
    (``pop``, ``auth``, ``tlife``; ``api``/``models`` load transitively). None of these
    import Home Assistant at module scope.

    Normal import succeeds under Home Assistant or under pytest (where conftest stubs
    ``homeassistant``/``voluptuous``/``aiohttp``). Standalone — a plain venv or CI with
    only ``cryptography``/``pyjwt`` — importing the package would run its ``__init__``
    and pull in Home Assistant, so we register a package *shell* (with ``__path__``) so
    the real ``__init__`` never executes, then load each leaf file directly. Submodule
    imports between leaves (``from .pop import …``) then resolve through that shell.
    """
    names = ("const", "tlife_dat", "tlife_auth", "pop", "api", "models", "auth", "tlife")
    try:
        import importlib

        pkg = importlib.import_module("custom_components.syncup_drive")
        return {name: importlib.import_module(f"{pkg.__name__}.{name}") for name in names}
    except ModuleNotFoundError:
        pass

    import importlib.util

    pkg = "custom_components.syncup_drive"
    pkg_dir = REPO_ROOT / "custom_components" / "syncup_drive"

    if "custom_components" not in sys.modules:
        parent = types.ModuleType("custom_components")
        parent.__path__ = [str(REPO_ROOT / "custom_components")]  # type: ignore[attr-defined]
        sys.modules["custom_components"] = parent
    if pkg not in sys.modules:
        shell = types.ModuleType(pkg)
        shell.__path__ = [str(pkg_dir)]  # type: ignore[attr-defined]
        shell.__package__ = pkg
        sys.modules[pkg] = shell

    def _load(name: str) -> Any:
        full = f"{pkg}.{name}"
        if full in sys.modules:
            return sys.modules[full]
        spec = importlib.util.spec_from_file_location(full, pkg_dir / f"{name}.py")
        if spec is None or spec.loader is None:  # pragma: no cover - defensive
            raise ImportError(f"cannot load {full} from {pkg_dir}")
        module = importlib.util.module_from_spec(spec)
        module.__package__ = pkg
        sys.modules[full] = module
        spec.loader.exec_module(module)
        return module

    # Load in dependency order so each leaf's relative imports are already resolved.
    return {name: _load(name) for name in names}


_mods = _load_integration_modules()
_const = _mods["const"]
_tlife_auth = _mods["tlife_auth"]
_tlife_dat = _mods["tlife_dat"]
_pop = _mods["pop"]
_auth = _mods["auth"]
_tlife = _mods["tlife"]

TLIFE_DAT_BASE_URL: str = _const.TLIFE_DAT_BASE_URL
TLIFE_BASE_URL: str = _const.TLIFE_BASE_URL
TLIFE_EP_DASHBOARD: str = _const.TLIFE_EP_DASHBOARD
AUTH_TLIFE_POP: str = _const.AUTH_TLIFE_POP
CONF_DAT: str = _const.CONF_DAT
CONF_DAT_DEVICE_ID: str = _const.CONF_DAT_DEVICE_ID
CONF_DH_PRIVATE_KEY: str = _const.CONF_DH_PRIVATE_KEY
CONF_POP_PRIVATE_KEY: str = _const.CONF_POP_PRIVATE_KEY
CONF_SSO_SESSION_ID: str = _const.CONF_SSO_SESSION_ID
CONF_USER_ID: str = _const.CONF_USER_ID

async_mint_id_token = _tlife_auth.async_mint_id_token
async_nas_app_auth = _tlife_auth.async_nas_app_auth
decode_jwt_exp = _tlife_auth.decode_jwt_exp
token_seconds_remaining = _tlife_auth.token_seconds_remaining

DatProvisionError = _tlife_dat.DatProvisionError
DeviceKeyMaterial = _tlife_dat.DeviceKeyMaterial
self_provision_dat = _tlife_dat.self_provision_dat

generate_device_key = _pop.generate_device_key
load_private_key = _pop.load_private_key
private_key_to_pem = _pop.private_key_to_pem

AuthConfig = _auth.AuthConfig
SyncUpDriveAuthManager = _auth.SyncUpDriveAuthManager
TLifeApiClient = _tlife.TLifeApiClient


class ProbeError(Exception):
    """A usage/configuration error that should be reported without a traceback."""


def _fingerprint(value: str) -> str:
    """A short, non-reversible tag for a secret so two runs can be compared safely."""
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _redact(value: str | None, *, keep: int = 4) -> str:
    """Render a secret safely — never the whole value.

    ``keep`` trailing characters are shown (0 shows none), plus a fingerprint and
    length so two values can be compared without exposing either.
    """
    if not value:
        return "(none)"
    tail = "" if keep <= 0 else value[-keep:]
    lead = f"…{tail}" if tail else "…"
    return f"{lead} (fp:{_fingerprint(value)}, len={len(value)})"


def find_device_material(obj: Any) -> dict[str, Any]:
    """Pull the integration's stored auth material out of a config-entry-ish object.

    Accepts the entry's ``data`` dict directly, a full entry object with a ``data``
    key, or a whole ``.storage/core.config_entries`` document — the first nested dict
    carrying both ``pop_private_key`` and ``dat`` wins. Only the fields this probe
    needs are returned; everything else is ignored.
    """
    wanted = (
        CONF_POP_PRIVATE_KEY,
        CONF_DH_PRIVATE_KEY,
        CONF_DAT,
        CONF_DAT_DEVICE_ID,
        CONF_USER_ID,
        CONF_SSO_SESSION_ID,
    )

    def walk(node: Any) -> dict[str, Any] | None:
        if isinstance(node, dict):
            if CONF_POP_PRIVATE_KEY in node and CONF_DAT in node:
                return {k: node.get(k) for k in wanted}
            for child in node.values():
                hit = walk(child)
                if hit is not None:
                    return hit
        elif isinstance(node, list):
            for child in node:
                hit = walk(child)
                if hit is not None:
                    return hit
        return None

    found = walk(obj)
    if found is None:
        raise ProbeError(
            "no SyncUP DRIVE auth material in --entry "
            f"(need a dict carrying '{CONF_POP_PRIVATE_KEY}' and '{CONF_DAT}')"
        )
    return found


def _read_text(path: str, label: str) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError as err:
        raise ProbeError(f"cannot read {label} ({path}): {err}") from err
    if not text:
        raise ProbeError(f"{label} is empty ({path})")
    return text


def _load_session_file(path: str) -> tuple[str, str]:
    """Read ``(sso_session_id, user_id)`` from a session JSON file.

    Accepts a single ``{"sso_session_id": ..., "user_id": ...}`` object or the
    extractor's list of pairs — from a list, the latest pair that reached an
    id_token is preferred, else the last one. ``uid:`` prefixes are stripped.
    """
    try:
        doc = json.loads(_read_text(path, "--session-file"))
    except json.JSONDecodeError as err:
        raise ProbeError(f"--session-file is not valid JSON: {err}") from err
    if isinstance(doc, list):
        if not doc:
            raise ProbeError("--session-file list is empty")
        verified = [d for d in doc if isinstance(d, dict) and d.get("with_id_token")]
        chosen = (verified or doc)[-1]
    elif isinstance(doc, dict):
        chosen = doc
    else:
        raise ProbeError("--session-file must be a JSON object or list")
    sso = chosen.get("sso_session_id")
    user = str(chosen.get("user_id") or chosen.get("raw_user_id") or "")
    if user.startswith("uid:"):
        user = user[4:]
    if not sso or not user:
        raise ProbeError("--session-file entry lacks sso_session_id/user_id")
    return sso, user


def gather_inputs(args: argparse.Namespace) -> dict[str, Any]:
    """Resolve device material + session from --entry and/or explicit flags."""
    material: dict[str, Any] = dict.fromkeys(
        (
            CONF_POP_PRIVATE_KEY,
            CONF_DH_PRIVATE_KEY,
            CONF_DAT,
            CONF_DAT_DEVICE_ID,
            CONF_USER_ID,
            CONF_SSO_SESSION_ID,
        )
    )

    if args.entry:
        try:
            doc = json.loads(_read_text(args.entry, "--entry"))
        except json.JSONDecodeError as err:
            raise ProbeError(f"--entry is not valid JSON: {err}") from err
        material.update(find_device_material(doc))

    if args.session_file:
        sso, user = _load_session_file(args.session_file)
        material[CONF_SSO_SESSION_ID] = sso
        material[CONF_USER_ID] = user

    if args.generate_keys:
        rsa_pem, dh_pem = DeviceKeyMaterial.generate().to_pems()
        material[CONF_POP_PRIVATE_KEY] = rsa_pem
        material[CONF_DH_PRIVATE_KEY] = dh_pem

    # Explicit flags override whatever came from --entry.
    if args.rsa_key:
        material[CONF_POP_PRIVATE_KEY] = _read_text(args.rsa_key, "--rsa-key")
    if args.dh_key:
        material[CONF_DH_PRIVATE_KEY] = _read_text(args.dh_key, "--dh-key")
    if args.dat_file:
        material[CONF_DAT] = _read_text(args.dat_file, "--dat-file")
    if args.device_id:
        material[CONF_DAT_DEVICE_ID] = args.device_id
    if args.user_id:
        material[CONF_USER_ID] = args.user_id
    if args.sso_session_id:
        material[CONF_SSO_SESSION_ID] = args.sso_session_id

    missing = [
        label
        for label, key in (
            ("RSA PoP key", CONF_POP_PRIVATE_KEY),
            ("DH key", CONF_DH_PRIVATE_KEY),
            ("user id", CONF_USER_ID),
            ("sso_session_id", CONF_SSO_SESSION_ID),
        )
        if not material.get(key)
    ]
    # When self-provisioning, the DAT and device id are generated; else required.
    if not (args.provision or args.generate_keys):
        if not material.get(CONF_DAT_DEVICE_ID):
            missing.append("device id")
        if not material.get(CONF_DAT):
            missing.append("DAT")
    if missing:
        raise ProbeError("missing required input(s): " + ", ".join(missing))

    return material


async def mint_from_material(
    session: Any,
    material: dict[str, Any],
    *,
    base_url: str,
    timeout: float = 15.0,
    provision: bool = False,
) -> dict[str, Any]:
    """Self-provision (optionally), mint the id_token, and return a result summary."""
    try:
        keys = DeviceKeyMaterial.from_pems(
            material[CONF_POP_PRIVATE_KEY], material[CONF_DH_PRIVATE_KEY]
        )
    except (DatProvisionError, ValueError) as err:
        raise ProbeError(f"could not load device keys: {err}") from err

    dat = material.get(CONF_DAT)
    device_id = material.get(CONF_DAT_DEVICE_ID)

    if provision:
        print("→ self-provisioning a fresh DAT (ignoring any supplied DAT)…")
        try:
            prov = await self_provision_dat(session, base_url, keys)
        except DatProvisionError as err:
            raise ProbeError(f"DAT self-provision failed: {err}") from err
        dat = prov.dat
        device_id = prov.device_id_b64
        print(f"  DAT minted ({_redact(dat)}), device-id {_redact(device_id)}")

    print(
        "→ minting id_token via ras/v3/token "
        f"(sso {_redact(material[CONF_SSO_SESSION_ID])}, "
        f"user {_redact(material[CONF_USER_ID])})…"
    )
    minted = await async_mint_id_token(
        session,
        base_url,
        dat=dat,
        device_id_b64=device_id,
        user_id=material[CONF_USER_ID],
        sso_session_id=material[CONF_SSO_SESSION_ID],
        rsa_private_key=keys.rsa_private,
        timeout=timeout,
    )

    exp = decode_jwt_exp(minted.id_token)
    ttl = token_seconds_remaining(minted.id_token)
    return {
        "ok": True,
        "id_token": minted.id_token,
        "id_token_exp": exp,
        "id_token_exp_utc": datetime.fromtimestamp(exp, UTC).isoformat() if exp else None,
        "id_token_ttl_seconds": None if ttl is None else round(ttl),
        "sso_session_id": minted.sso_session_id,
        "sso_rolled": minted.sso_session_id != material[CONF_SSO_SESSION_ID],
    }


def _swk_amr(token: str) -> list[str]:
    """Return the ``amr`` claim of the swk id_token as a list (the binding signal)."""
    amr = _tlife_auth._jwt_claims(token).get("amr")
    if isinstance(amr, str):
        return amr.split()
    if isinstance(amr, list):
        return [str(x) for x in amr]
    return []


def _amr_completed(amr_status: dict[str, Any]) -> bool:
    """True when both ``swkr`` and ``swk`` report ``status == "completed"``."""

    def done(key: str) -> bool:
        node = amr_status.get(key)
        return isinstance(node, dict) and str(node.get("status", "")).lower() == "completed"

    return done("swkr") and done("swk")


async def full_chain_from_material(
    session: Any,
    material: dict[str, Any],
    *,
    base_url: str,
    data_base_url: str,
    dashboard_endpoint: str,
    timeout: float = 15.0,
    provision: bool = False,
) -> dict[str, Any]:
    """Drive the whole live data path and verify the swk upgrade + dashboard.

    DAT self-provision (optional) → ``async_mint_id_token`` → ``async_nas_app_auth``
    (swk) → the real :class:`TLifeApiClient` profile bootstrap + ``fetch/dashboard`` →
    ``map_dashboard``. Reuses the integration's own code at every hop, so a green run
    proves the integration's data poll works with these inputs. Returns a summary with
    an ``nas`` section (``amr_status`` + the token's ``amr`` claim) and a ``dashboard``
    section (HTTP ok + mapped vehicles).
    """
    try:
        keys = DeviceKeyMaterial.from_pems(
            material[CONF_POP_PRIVATE_KEY], material[CONF_DH_PRIVATE_KEY]
        )
    except (DatProvisionError, ValueError) as err:
        raise ProbeError(f"could not load device keys: {err}") from err

    dat = material.get(CONF_DAT)
    device_id = material.get(CONF_DAT_DEVICE_ID)

    if provision:
        print("→ self-provisioning a fresh DAT (ignoring any supplied DAT)…")
        try:
            prov = await self_provision_dat(session, base_url, keys)
        except DatProvisionError as err:
            raise ProbeError(f"DAT self-provision failed: {err}") from err
        dat = prov.dat
        device_id = prov.device_id_b64
        print(f"  DAT minted ({_redact(dat)}), device-id {_redact(device_id)}")

    # 1. Mint the 1-hour id_token (surfaces access_token / sessionJWT / ban / msisdn).
    print(
        "→ minting id_token via ras/v3/token "
        f"(sso {_redact(material[CONF_SSO_SESSION_ID])}, "
        f"user {_redact(material[CONF_USER_ID])})…"
    )
    minted = await async_mint_id_token(
        session,
        base_url,
        dat=dat,
        device_id_b64=device_id,
        user_id=material[CONF_USER_ID],
        sso_session_id=material[CONF_SSO_SESSION_ID],
        rsa_private_key=keys.rsa_private,
        timeout=timeout,
    )
    print(
        f"  id_token minted (ttl {token_seconds_remaining(minted.id_token)}s); "
        f"ban {'present' if minted.ban else 'MISSING'}, "
        f"msisdn {'present' if minted.msisdn else 'MISSING'}, "
        f"sessionJWT {'present' if minted.session_jwt else 'MISSING'}, "
        f"session-id {'present' if minted.session_number else 'MISSING'}"
    )

    # 2. Upgrade to the device-key-attested (swk) id_token the gateway requires.
    device_auth_key = load_private_key(private_key_to_pem(generate_device_key()))
    print("→ upgrading to the swk id_token via nas/v1/app/auth…")
    nas_details: dict[str, Any] = {}
    swk_token = await async_nas_app_auth(
        session,
        base_url,
        dat=dat,
        device_id_b64=device_id,
        rsa_private_key=keys.rsa_private,
        device_auth_private_key=device_auth_key,
        user_id=minted.user_id or material[CONF_USER_ID],
        msisdn=minted.msisdn or "",
        ban=minted.ban or "",
        session_jwt=minted.session_jwt or "",
        timeout=timeout,
        details=nas_details,
    )
    amr_status = nas_details.get("amr_status", {})
    amr_claim = _swk_amr(swk_token)
    completed = _amr_completed(amr_status)
    print(
        f"  nas HTTP {nas_details.get('http_status')}, "
        f"amrStatus completed={completed}, token amr={amr_claim or '(none)'}"
    )

    # 3. Poll the dashboard through the real client (profile bootstrap + fetch + map).
    print("→ polling fetch/dashboard through TLifeApiClient (profile bootstrap + map)…")
    config = AuthConfig(
        mode=AUTH_TLIFE_POP,
        token=swk_token,
        originator_token=swk_token,
        expires_at=decode_jwt_exp(swk_token),
        pop_private_key_pem=material[CONF_POP_PRIVATE_KEY],
        dh_private_key_pem=material[CONF_DH_PRIVATE_KEY],
        dat=dat,
        dat_device_id=device_id,
        dat_base_url=base_url,
        user_id=minted.user_id or material[CONF_USER_ID],
        sso_session_id=minted.sso_session_id,
        session_id=minted.session_number,
    )
    manager = SyncUpDriveAuthManager(config, timeout=timeout)
    client = TLifeApiClient(
        session,
        manager,
        base_url=data_base_url,
        dashboard_endpoint=dashboard_endpoint,
        timeout=timeout,
    )
    dashboard_ok = True
    dashboard_error: str | None = None
    vehicles: dict[str, Any] = {}
    try:
        vehicles = await client.async_fetch_vehicles()
    except Exception as err:  # surface the gateway's rejection, don't crash the probe
        dashboard_ok = False
        dashboard_error = f"{type(err).__name__}: {err}"
        print(f"  dashboard FAILED: {dashboard_error}")
    else:
        located = sum(1 for v in vehicles.values() if getattr(v, "location", None))
        print(f"  dashboard 200 → {len(vehicles)} vehicle(s), {located} with location")

    return {
        "ok": dashboard_ok and completed and bool(vehicles),
        "id_token_ttl_seconds": (
            None
            if token_seconds_remaining(minted.id_token) is None
            else round(token_seconds_remaining(minted.id_token))
        ),
        "nas": {
            "http_status": nas_details.get("http_status"),
            "amr_status": amr_status,
            "amr_completed": completed,
            "token_amr": amr_claim,
        },
        "dashboard": {
            "ok": dashboard_ok,
            "error": dashboard_error,
            "vehicle_count": len(vehicles),
            "vehicles": {
                vid: {
                    "name": getattr(v, "name", None),
                    "has_location": bool(getattr(v, "location", None)),
                    "latitude": getattr(getattr(v, "location", None), "latitude", None),
                    "longitude": getattr(getattr(v, "location", None), "longitude", None),
                }
                for vid, v in vehicles.items()
            },
        },
        "sso_rolled": minted.sso_session_id != material[CONF_SSO_SESSION_ID],
    }


async def run_probe(args: argparse.Namespace, session: Any) -> dict[str, Any]:
    """Resolve inputs from ``args`` and run the requested probe (mint or full chain)."""
    material = gather_inputs(args)
    if args.full:
        return await full_chain_from_material(
            session,
            material,
            base_url=args.base_url,
            data_base_url=args.data_base_url,
            dashboard_endpoint=args.dashboard_endpoint,
            timeout=args.timeout,
            provision=args.provision or args.generate_keys,
        )
    return await mint_from_material(
        session,
        material,
        base_url=args.base_url,
        timeout=args.timeout,
        provision=args.provision or args.generate_keys,
    )


def print_full_summary(result: dict[str, Any]) -> None:
    """Print a secret-safe PASS/FAIL summary of the full data-path verification."""
    nas = result["nas"]
    dash = result["dashboard"]
    print("\n=== swk data-path verification ===")
    a = "PASS" if nas["amr_completed"] else "FAIL"
    print(
        f"  (a) nas/v1/app/auth swk upgrade: {a} "
        f"(HTTP {nas['http_status']}, amrStatus={nas['amr_status'] or '(none)'}, "
        f"token amr={nas['token_amr'] or '(none)'})"
    )
    b = "PASS" if dash["ok"] else "FAIL"
    detail = dash["error"] if dash["error"] else f"{dash['vehicle_count']} vehicle(s)"
    print(f"  (b) fetch/dashboard 200: {b} ({detail})")
    located = [v for v in dash["vehicles"].values() if v["has_location"]]
    c = "PASS" if located else ("PARTIAL" if dash["vehicles"] else "FAIL")
    print(f"  (c) map_dashboard → VehicleState: {c} "
          f"({len(dash['vehicles'])} mapped, {len(located)} with location)")
    for vid, v in dash["vehicles"].items():
        loc = "yes" if v["has_location"] else "no"
        print(f"      • {v['name'] or vid}: location={loc}")
    verdict = "✓ ALL GREEN" if result["ok"] else "✗ NOT fully green"
    print(f"\n{verdict} — swk upgrade {'and ' if result['ok'] else ''}"
          f"dashboard {'both verified live' if result['ok'] else 'see above'}.")


def print_summary(result: dict[str, Any], *, show_token: bool) -> None:
    """Print a human-readable, secret-safe summary of a successful mint."""
    if "nas" in result:
        print_full_summary(result)
        return
    print("\n✓ id_token mint OK — the ras/v3/token link works with these inputs.")
    ttl = result["id_token_ttl_seconds"]
    if ttl is not None:
        print(f"  expires: {result['id_token_exp_utc']}  ({ttl // 60} min / {ttl}s remaining)")
    token = result["id_token"] if show_token else _redact(result["id_token"], keep=0)
    print(f"  id_token:       {token}")
    rolled = "  (rolled)" if result["sso_rolled"] else "  (unchanged)"
    print(f"  sso_session_id: {_redact(result['sso_session_id'])}{rolled}")
    if not show_token:
        print("  (re-run with --show-token to print the raw id_token)")


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Probe the T-Life ras/v3/token id_token mint in isolation.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--entry", help="JSON config entry (or core.config_entries) with stored keys/DAT")
    parser.add_argument("--rsa-key", help="PEM file: RSA PoP/cnf private key (overrides --entry)")
    parser.add_argument("--dh-key", help="PEM file: MODP-14 DH private key (overrides --entry)")
    parser.add_argument("--dat-file", help="Text file: the 8-day DAT (overrides --entry)")
    parser.add_argument("--device-id", help="base64 x-device-id handle (overrides --entry)")
    parser.add_argument("--user-id", help="verified user_id (U-… GUID); overrides --entry")
    parser.add_argument("--sso-session-id", help="verified sso_session_id; overrides --entry")
    parser.add_argument(
        "--session-file",
        help="JSON with sso_session_id + user_id (or the extractor's list); picks the verified pair",
    )
    parser.add_argument(
        "--generate-keys",
        action="store_true",
        help="generate fresh RSA+DH device keys and self-provision a DAT (no stored entry needed)",
    )
    parser.add_argument(
        "--provision",
        action="store_true",
        help="self-provision a fresh DAT first (also exercises the brass dat/v2 path)",
    )
    parser.add_argument("--base-url", default=TLIFE_DAT_BASE_URL, help="DAT/ras/nas (brass) base URL")
    parser.add_argument(
        "--full",
        action="store_true",
        help="drive the whole data path: mint → nas/v1/app/auth (swk) → fetch/dashboard → map",
    )
    parser.add_argument(
        "--data-base-url", default=TLIFE_BASE_URL, help="SyncUP data base URL (t-life host, --full)"
    )
    parser.add_argument(
        "--dashboard-endpoint",
        default=TLIFE_EP_DASHBOARD,
        help="dashboard endpoint path (--full)",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="per-request timeout (s)")
    parser.add_argument("--show-token", action="store_true", help="print the raw id_token")
    parser.add_argument(
        "--json", action="store_true", help="emit a JSON summary (token redacted unless --show-token)"
    )
    parser.add_argument("--self-test", action="store_true", help="run offline checks and exit")
    return parser


async def _amain(args: argparse.Namespace) -> int:
    try:
        import aiohttp
    except ImportError:
        print(
            "error: a live probe needs aiohttp (pip install aiohttp). "
            "Use --self-test for the offline check.",
            file=sys.stderr,
        )
        return 2

    try:
        async with aiohttp.ClientSession() as session:
            result = await run_probe(args, session)
    except ProbeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    except RuntimeError as err:
        # async_mint_id_token raises this with the HTTP status + server error_description.
        print(f"\n✗ id_token mint FAILED: {err}", file=sys.stderr)
        print(
            "  (the link downstream of 2FA is where it broke — DAT, DatPop, or body; "
            "the password/2FA steps were not touched.)",
            file=sys.stderr,
        )
        return 1

    if args.json:
        payload = dict(result)
        if not args.show_token and "id_token" in payload:
            payload["id_token"] = _redact(result["id_token"], keep=0)
            payload["sso_session_id"] = _redact(result["sso_session_id"])
        print(json.dumps(payload, indent=2, default=str))
    else:
        print_summary(result, show_token=args.show_token)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return _self_test()
    return asyncio.run(_amain(args))


# --------------------------------------------------------------------------- self-test


def _install_aiohttp_stub() -> None:
    """Inject a minimal aiohttp so the offline self-test can run without the package."""
    try:
        import aiohttp  # noqa: F401

        return
    except ImportError:
        pass
    mod = types.ModuleType("aiohttp")

    class ClientError(Exception):
        pass

    class ClientTimeout:
        def __init__(self, total: float | None = None, **kwargs: Any) -> None:
            self.total = total

    mod.ClientError = ClientError  # type: ignore[attr-defined]
    mod.ClientTimeout = ClientTimeout  # type: ignore[attr-defined]
    sys.modules["aiohttp"] = mod


class _FakeMintResponse:
    """A fake ras/v3/token response for the offline self-test."""

    status = 200

    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    async def __aenter__(self) -> _FakeMintResponse:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def json(self, content_type: str | None = None) -> Any:
        return self._payload


class _FakeMintSession:
    """Records the POST and returns a canned minted-token response."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.posted: dict[str, Any] = {}

    def post(self, url: str, **kwargs: Any) -> _FakeMintResponse:
        self.posted = {"url": url, **kwargs}
        return _FakeMintResponse(self._payload)


class _FakeRoutedResponse:
    """A fake aiohttp response with status + headers, for the full-chain self-test."""

    def __init__(
        self, status: int, payload: Any, headers: dict[str, str] | None = None
    ) -> None:
        self.status = status
        self._payload = payload
        self.headers = headers or {}

    async def __aenter__(self) -> _FakeRoutedResponse:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def json(self, content_type: str | None = None) -> Any:
        return self._payload

    async def read(self) -> bytes:
        return b""


class _FakeRoutedSession:
    """Routes POSTs by URL suffix to canned responses (full-chain self-test)."""

    def __init__(self, routes: dict[str, _FakeRoutedResponse]) -> None:
        self._routes = routes
        self.hits: list[str] = []

    def post(self, url: str, **kwargs: Any) -> _FakeRoutedResponse:
        for suffix, resp in self._routes.items():
            if url.endswith(suffix):
                self.hits.append(suffix)
                return resp
        raise AssertionError(f"no fake route for {url}")


def _self_test() -> int:
    """Offline checks: material extraction, redaction, and a real mint vs. a fake server."""
    import base64

    _install_aiohttp_stub()

    # 1. find_device_material digs the fields out of a nested config-entry document.
    entry_doc = {
        "data": {
            "entries": [
                {"domain": "other", "data": {"foo": "bar"}},
                {
                    "domain": "syncup_drive",
                    "data": {
                        CONF_POP_PRIVATE_KEY: "RSA_PEM",
                        CONF_DH_PRIVATE_KEY: "DH_PEM",
                        CONF_DAT: "DAT_VALUE",
                        CONF_DAT_DEVICE_ID: "DEVID",
                        CONF_USER_ID: "U-123",
                        CONF_SSO_SESSION_ID: "SSO-1",
                        "token": "unused",
                    },
                },
            ]
        }
    }
    found = find_device_material(entry_doc)
    assert found[CONF_DAT] == "DAT_VALUE", found
    assert found[CONF_USER_ID] == "U-123", found
    assert "token" not in found, "only the needed fields should be returned"
    try:
        find_device_material({"nothing": "here"})
    except ProbeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ProbeError for a doc with no material")

    # 2. redaction never leaks the whole secret, including keep=0.
    red = _redact("supersecretvalue")
    assert "supersecretvalue" not in red and "fp:" in red, red
    assert "secret" not in _redact("supersecretvalue", keep=0)
    assert _redact(None) == "(none)"

    # 3. drive the REAL async_mint_id_token against a fake ras/v3/token server.
    keys = DeviceKeyMaterial.generate()
    rsa_pem, dh_pem = keys.to_pems()

    def _jwt(exp: int) -> str:
        def seg(obj: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        return f"{seg({'alg': 'RS256'})}.{seg({'exp': exp})}.sig"

    minted_jwt = _jwt(4102444800)  # 2100-01-01
    session = _FakeMintSession(
        {"id_tokens": [{"id_token.direct": minted_jwt}], "sso_session_id": "SSO-ROLLED"}
    )
    material = {
        CONF_POP_PRIVATE_KEY: rsa_pem,
        CONF_DH_PRIVATE_KEY: dh_pem,
        CONF_DAT: "FAKE_DAT",
        CONF_DAT_DEVICE_ID: "DEVID",
        CONF_USER_ID: "U-9",
        CONF_SSO_SESSION_ID: "SSO-9",
    }

    result = asyncio.run(
        mint_from_material(session, material, base_url="https://example.invalid/")
    )
    assert result["ok"] is True
    assert result["id_token"] == minted_jwt, result
    assert result["sso_session_id"] == "SSO-ROLLED", result
    assert result["sso_rolled"] is True, result
    assert result["id_token_ttl_seconds"] and result["id_token_ttl_seconds"] > 0, result
    # The request actually hit ras/v3/token and carried a signed DatPop.
    assert session.posted["url"].endswith("/ras/v3/token"), session.posted
    assert session.posted["headers"].get("x-authorization"), "missing DatPop x-authorization"

    # 4. drive the REAL full chain (mint → nas swk → dashboard → map) end-to-end
    #    against a URL-routing fake transport, exercising async_nas_app_auth + the real
    #    TLifeApiClient + map_dashboard. (DAT self-provision crypto is covered by
    #    tests/test_tlife_dat.py; here a DAT is supplied so we skip the DH handshake.)
    def _jwt_claims(claims: dict[str, Any]) -> str:
        def seg(obj: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        return f"{seg({'alg': 'RS256'})}.{seg(claims)}.sig"

    far = 4102444800  # 2100-01-01
    access_jwt = _jwt_claims(
        {"exp": far, "accountPicker": {"ban": "BAN123", "msisdn": "15551234567"}}
    )
    id_jwt = _jwt_claims({"exp": far, "nonce": "15551234567"})
    swk_jwt = _jwt_claims({"exp": far, "amr": "swkr swk"})
    dashboard_payload = {
        "data": {
            "syncupResponse": {
                "devices": [{"id": "DEV1", "status": "ACTIVE", "model": "SD-7000T1"}],
                "items": [
                    {
                        "thingType": "DRIVE",
                        "thingId": "THING-1",
                        "thingName": "Test Car",
                        "deviceId": "DEV1",
                        "hasLatitude": True,
                        "latitude": 47.6,
                        "hasLongitude": True,
                        "longitude": -122.3,
                        "hasLastUpdatedAt": True,
                        "lastUpdatedAt": 1700000000000,
                    }
                ],
            }
        }
    }
    routed = _FakeRoutedSession(
        {
            "/ras/v3/token": _FakeRoutedResponse(
                200,
                {
                    "id_tokens": [{"id_token.direct": id_jwt}],
                    "sso_session_id": "SSO-ROLLED",
                    "access_token": access_jwt,
                    "sessionJWT": "SESSION-JWT",
                    "user_id": "U-9",
                },
                headers={"session_number": "SESS-NUM-1"},
            ),
            "/nas/v1/app/auth": _FakeRoutedResponse(
                200,
                {
                    "data": {
                        "idTokens": [{"id_token.direct": swk_jwt}],
                        "amrStatus": {
                            "swkr": {"status": "completed"},
                            "swk": {"status": "completed"},
                        },
                    }
                },
            ),
            "/profile/v2/fetch/profile": _FakeRoutedResponse(
                200, {}, headers={"x-kyobi-participantkey": "PKEY-1"}
            ),
            "/syncup/v3/auth/fetch/dashboard": _FakeRoutedResponse(200, dashboard_payload),
        }
    )
    full = asyncio.run(
        full_chain_from_material(
            routed,
            {
                CONF_POP_PRIVATE_KEY: rsa_pem,
                CONF_DH_PRIVATE_KEY: dh_pem,
                CONF_DAT: "FAKE_DAT",
                CONF_DAT_DEVICE_ID: "DEVID",
                CONF_USER_ID: "U-9",
                CONF_SSO_SESSION_ID: "SSO-9",
            },
            base_url="https://brass.invalid/",
            data_base_url="https://data.invalid/",
            dashboard_endpoint=TLIFE_EP_DASHBOARD,
        )
    )
    assert full["ok"] is True, full
    assert full["nas"]["amr_completed"] is True, full["nas"]
    assert full["nas"]["token_amr"] == ["swkr", "swk"], full["nas"]
    assert full["dashboard"]["ok"] is True, full["dashboard"]
    assert full["dashboard"]["vehicle_count"] == 1, full["dashboard"]
    veh = next(iter(full["dashboard"]["vehicles"].values()))
    assert veh["has_location"] and veh["latitude"] == 47.6, veh
    # every hop was actually exercised through the integration's own code.
    assert set(routed.hits) >= {
        "/ras/v3/token",
        "/nas/v1/app/auth",
        "/profile/v2/fetch/profile",
        "/syncup/v3/auth/fetch/dashboard",
    }, routed.hits

    print("self-test OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
