"""T-Life token-lifetime helpers and sso_session re-auth (``ras/v3/token``).

Reverse-engineered from a T-Life 12.6.1 capture; see ``docs/TLIFE_RECON_FINDINGS.md``.

Background: the SyncUP API bearer is an ~8-day token (``aud=TWorldDAT``,
sender-constrained via ``cnf`` to the device key) minted through the DAT flow. The
``dat/v2/token`` step signs an AES-encrypted ``Device_Attributes`` blob that is NOT
reproduced here, so this module does not self-provision that API token.

What it provides:

* **Expiry parsing** — so the integration can detect an expired/near-expired token
  and raise so Home Assistant prompts the user to re-supply one (reauth), rather
  than silently failing to poll.
* **A faithful ``sso_session`` re-auth call.** Important caveat: in the capture that
  call returns a short-lived (~1h) ``aud=TWorld`` TMO-ID token *without* a ``cnf``
  claim — i.e. **not** the ``aud=TWorldDAT`` API bearer. It is exposed here for
  completeness / future work and is deliberately **not** wired in as the API token,
  because feeding the API a wrong-audience token would break polling.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any

RAS_TOKEN_PATH = "ras/v3/token"
DEFAULT_SCOPE = (
    "TMO_ID_profile extended_lines consent associated_lines openid role ban_roles"
)


def _b64url_json(segment: str) -> dict[str, Any]:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))


def decode_jwt_exp(token: str | None) -> float | None:
    """Return the ``exp`` (epoch seconds) of a JWT, or None if unavailable."""
    if not token or not isinstance(token, str):
        return None
    raw = token[7:] if token.lower().startswith("bearer ") else token
    parts = raw.split(".")
    if len(parts) < 2:
        return None
    try:
        exp = _b64url_json(parts[1]).get("exp")
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        return float(exp)
    return None


def token_seconds_remaining(token: str | None, *, now: float | None = None) -> float | None:
    """Seconds until the token's ``exp``; negative if expired; None if unknown."""
    exp = decode_jwt_exp(token)
    if exp is None:
        return None
    return exp - (now if now is not None else time.time())


def build_sso_refresh_body(
    sso_session_id: str,
    user_id: str,
    *,
    client_id: str = "TWorld",
    scope: str = DEFAULT_SCOPE,
    device: dict[str, Any] | None = None,
    trans_id: str | None = None,
) -> dict[str, Any]:
    """Assemble the ``ras/v3/token`` body for an sso_session token exchange."""
    return {
        "client_id": client_id,
        "sso_session_id": sso_session_id,
        "user_id": user_id,
        "login_hint": user_id,
        "platform": "android",
        "trans_id": trans_id or str(uuid.uuid4()),
        "scope": scope,
        "access_type": "offline",
        "response_type": "code",
        "approval_prompt": "auto",
        "redirect_uri": "https://localhost",
        "state": "false",
        "display": "sdk",
        "re_auth": "auto",
        "response_selection": "id_token.direct",
        "web_session": True,
        "keep_me_logged_in": False,
        "linelinkoption": "skip",
        "isLinkALineFlow": "false",
        "device": device or {},
    }


async def refresh_via_sso(
    session: Any,
    dat_base_url: str,
    body: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Call ``ras/v3/token`` with an sso_session body and return the JSON response.

    ``headers`` must already carry a valid ``authorization`` + PoP (``x-authorization``)
    for the request, as the endpoint is itself authenticated. See the module caveat:
    the returned ``access_token`` is a TMO-ID token, not the SyncUP API bearer.
    """
    try:
        import aiohttp
    except ImportError as err:  # pragma: no cover
        raise RuntimeError("refresh_via_sso requires aiohttp") from err

    url = dat_base_url.rstrip("/") + "/" + RAS_TOKEN_PATH
    async with session.post(
        url,
        json=body,
        headers={"content-type": "application/json; charset=utf-8", **headers},
        timeout=aiohttp.ClientTimeout(total=timeout),
    ) as response:
        payload = await response.json(content_type=None)
    if not isinstance(payload, dict):
        raise ValueError("ras/v3/token returned a non-object response")
    return payload
