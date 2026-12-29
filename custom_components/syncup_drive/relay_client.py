"""App-host relay consumer (auth_mode == ``AUTH_TLIFE_RELAY``).

The ``swk``-attested id_token the SyncUP data gateway requires can only be minted by
the real T-Life app (it authorises a DAT that completed the native-app 2FA bridge; see
``docs/KNOWLEDGE_BASE.md`` §8b/§9). This module lets Home Assistant poll the vehicle
**without** minting, by consuming a small local **relay** service that the owner runs
next to the real app on a donor phone (behind a capture proxy). See
``docs/APPHOST_RELAY.md`` for the relay and its endpoint contract.

The relay exposes, over localhost HTTP:

* ``GET /tokens``   → the app's live ``swk`` id_token + ``session-id`` (+ participant
  key / kyobi device id), as JSON.
* ``GET /vehicles`` → the latest decoded ``fetch/dashboard`` payload the app itself
  fetched (passive cache; no key, guaranteed-valid because the app signed it).
* ``GET /health``   → liveness.

Two consumer strategies (the relayed ``swk`` token is ``cnf``-bound to the app's
in-keystore key, so whether HA can sign a valid per-request PoP for its **own** polls is
unproven — hence both are offered and the live test decides):

* ``data``  — map the relay's ``/vehicles`` cache. Key-free; always valid; only as fresh
  as the app's own polling cadence.
* ``token`` — fetch ``/tokens`` and drive the normal :class:`.tlife.TLifeApiClient`
  dashboard poll, signing the PoP with HA's **own** key. Fresh-on-demand, but fails if
  the gateway enforces the PoP↔``cnf`` binding.
* ``auto``  — try ``data`` first; fall back to ``token`` when the cache is empty.

This module is Home-Assistant-free at import time (``aiohttp`` and the sibling leaf
modules are imported lazily), so tools/tests can import it without Home Assistant.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from .const import (
    RELAY_STRATEGY_AUTO,
    RELAY_STRATEGY_DATA,
    RELAY_STRATEGY_TOKEN,
)

# Relay endpoint paths (relative to the configured relay base URL).
RELAY_EP_TOKENS = "tokens"
RELAY_EP_VEHICLES = "vehicles"
RELAY_EP_HEALTH = "health"

# Header carrying the optional relay shared secret.
RELAY_AUTH_HEADER = "x-relay-token"

# Accepted consumer strategies (membership check without importing the list form).
RELAY_STRATEGIES_SET = frozenset(
    {RELAY_STRATEGY_DATA, RELAY_STRATEGY_TOKEN, RELAY_STRATEGY_AUTO}
)


@dataclass
class RelayTokens:
    """The live app credentials the relay scraped from the proxied T-Life traffic."""

    swk_id_token: str
    session_id: str | None = None
    participant_key: str | None = None
    kyobi_device_id: str | None = None
    user_id: str | None = None
    captured_at: float | None = None


def _relay_headers(auth_token: str | None) -> dict[str, str]:
    headers = {"accept": "application/json"}
    if auth_token:
        headers[RELAY_AUTH_HEADER] = auth_token
    return headers


async def _relay_get(
    session: Any,
    base_url: str,
    path: str,
    *,
    auth_token: str | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any]:
    """GET a relay endpoint; return ``(status, parsed_json_or_None)``.

    Network/relay-down errors raise ``SyncUpDriveConnectionError`` (so the coordinator
    treats a missing relay as a transient update failure, **not** an auth failure — the
    fix is to bring the donor-phone relay back, never an HA re-login).
    """
    from .api import SyncUpDriveConnectionError

    try:
        import aiohttp
    except ImportError:  # pragma: no cover - aiohttp always present under HA
        aiohttp = None  # type: ignore[assignment]

    url = base_url.rstrip("/") + "/" + path.lstrip("/")
    request_kwargs: dict[str, Any] = {"headers": _relay_headers(auth_token)}
    if aiohttp is not None:
        request_kwargs["timeout"] = aiohttp.ClientTimeout(total=timeout)
    try:
        async with session.get(url, **request_kwargs) as response:
            status = response.status
            try:
                payload = await response.json(content_type=None)
            except (ValueError, TypeError):
                payload = None
    except TimeoutError as err:
        raise SyncUpDriveConnectionError(
            f"App-host relay timed out after {timeout}s ({url})"
        ) from err
    except Exception as err:  # normalise aiohttp / OS errors to a connection error
        if aiohttp is not None and isinstance(err, aiohttp.ClientError):
            raise SyncUpDriveConnectionError(
                f"Could not reach the app-host relay ({url}): {err}"
            ) from err
        raise SyncUpDriveConnectionError(
            f"Unexpected error contacting the app-host relay ({url}): {err}"
        ) from err
    return status, payload


async def async_relay_reachable(
    session: Any,
    base_url: str,
    *,
    auth_token: str | None = None,
    timeout: float = 10.0,
) -> bool:
    """Return ``True`` when the relay answers its ``/health`` probe (HTTP 200).

    Used at config time to confirm the local relay process is up before creating the
    entry. Raises ``SyncUpDriveAuthError`` when the relay rejects the shared secret, and
    ``SyncUpDriveConnectionError`` (via :func:`_relay_get`) when it can't be reached.
    """
    from .api import SyncUpDriveAuthError

    status, _ = await _relay_get(
        session, base_url, RELAY_EP_HEALTH, auth_token=auth_token, timeout=timeout
    )
    if status in {401, 403}:
        raise SyncUpDriveAuthError(
            f"App-host relay rejected the request (HTTP {status}); check relay_auth_token"
        )
    return status == 200


async def async_fetch_relay_tokens(
    session: Any,
    base_url: str,
    *,
    auth_token: str | None = None,
    timeout: float = 10.0,
) -> RelayTokens:
    """Fetch the live ``swk`` credentials from the relay's ``/tokens`` endpoint."""
    from .api import SyncUpDriveAuthError, SyncUpDriveConnectionError

    status, payload = await _relay_get(
        session, base_url, RELAY_EP_TOKENS, auth_token=auth_token, timeout=timeout
    )
    if status in {401, 403}:
        raise SyncUpDriveAuthError(
            f"App-host relay rejected the request (HTTP {status}); check relay_auth_token"
        )
    if status in {404, 503}:
        # The app has not minted a token yet (or logged out). This is the owner's job
        # to fix on the phone, not an HA re-login, so surface it as a connection error.
        raise SyncUpDriveConnectionError(
            "App-host relay has no live T-Life token yet — open/refresh the T-Life app "
            "on the donor phone so it mints a swk token"
        )
    if status != 200 or not isinstance(payload, dict):
        raise SyncUpDriveConnectionError(
            f"App-host relay /tokens returned an unexpected response (HTTP {status})"
        )
    token = payload.get("swk_id_token") or payload.get("id_token")
    if not isinstance(token, str) or not token:
        raise SyncUpDriveConnectionError(
            "App-host relay /tokens response did not include a swk_id_token"
        )

    def _str(key: str) -> str | None:
        value = payload.get(key)
        return value if isinstance(value, str) and value else None

    captured_at = payload.get("captured_at")
    return RelayTokens(
        swk_id_token=token,
        session_id=_str("session_id"),
        participant_key=_str("participant_key"),
        kyobi_device_id=_str("kyobi_device_id"),
        user_id=_str("user_id"),
        captured_at=(
            float(captured_at)
            if isinstance(captured_at, (int, float)) and not isinstance(captured_at, bool)
            else None
        ),
    )


async def async_fetch_relay_dashboard(
    session: Any,
    base_url: str,
    *,
    auth_token: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any] | None:
    """Fetch the relay's cached ``fetch/dashboard`` payload (or ``None`` if empty)."""
    from .api import SyncUpDriveAuthError

    status, payload = await _relay_get(
        session, base_url, RELAY_EP_VEHICLES, auth_token=auth_token, timeout=timeout
    )
    if status in {401, 403}:
        raise SyncUpDriveAuthError(
            f"App-host relay rejected the request (HTTP {status}); check relay_auth_token"
        )
    if status in {404, 503}:
        return None  # nothing cached yet; caller decides whether to fall back
    if status == 200 and isinstance(payload, dict):
        return payload
    return None


class RelayAuthManager:
    """Auth adapter (duck-typed to :class:`.tlife.TLifeApiClient`) for the token poll.

    Instead of minting, each poll refetches the live ``swk`` token + session identity
    from the relay and signs the per-request PoP with HA's **own** device key. This is
    the experimental path (see the module docstring on PoP↔``cnf`` binding); the
    ``data`` strategy needs none of this.
    """

    def __init__(
        self,
        *,
        relay_url: str,
        pop_private_key_pem: str | None,
        auth_token: str | None = None,
        kyobi_device_id: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._relay_url = relay_url
        self._pop_private_key_pem = pop_private_key_pem
        self._auth_token = auth_token
        self._timeout = timeout
        self._pop_signer: Any = None
        self._token: str | None = None
        self._session_id: str | None = None
        self._participant_key: str | None = None
        self._kyobi_device_id: str | None = kyobi_device_id

    # --- TLifeApiClient contract -------------------------------------------------

    async def async_get_access_token(self, session: Any) -> str:
        """Refetch the live relayed token + session identity for this poll."""
        tokens = await async_fetch_relay_tokens(
            session, self._relay_url, auth_token=self._auth_token, timeout=self._timeout
        )
        self._token = tokens.swk_id_token
        self._session_id = tokens.session_id
        # The relay's participant key (if any) is authoritative for the relayed session;
        # adopt it so TLifeApiClient skips its own profile bootstrap.
        if tokens.participant_key:
            self._participant_key = tokens.participant_key
        if tokens.kyobi_device_id:
            self._kyobi_device_id = tokens.kyobi_device_id
        return self._token

    def get_headers(self) -> dict[str, str]:
        """``authorization`` / ``x-auth-originator`` = the relayed ``swk`` id_token."""
        from .const import TLIFE_HDR_AUTHORIZATION, TLIFE_HDR_ORIGINATOR

        if not self._token:
            return {}
        return {
            TLIFE_HDR_AUTHORIZATION: self._token,
            TLIFE_HDR_ORIGINATOR: self._token,
        }

    def build_pop_header(
        self,
        method: str,
        uri: str,
        headers: dict[str, str],
        *,
        body: str = "",
        ehts_fields: list[str] | tuple[str, ...] | None = None,
    ) -> str | None:
        """Sign the per-request PoP with HA's own device key (experimental path)."""
        if self._pop_signer is None:
            if not self._pop_private_key_pem:
                from .api import SyncUpDriveAuthError

                raise SyncUpDriveAuthError(
                    "Relay token strategy requires a device key (pop_private_key_pem)"
                )
            from .pop import PopSigner

            self._pop_signer = PopSigner.from_pem(self._pop_private_key_pem)
        return self._pop_signer.sign(
            method,
            uri,
            headers,
            body=body,
            ehts_fields=list(ehts_fields) if ehts_fields else None,
        )

    @property
    def syncup_session_id(self) -> str | None:
        return self._session_id

    @property
    def participant_key(self) -> str | None:
        return self._participant_key

    async def ensure_kyobi_device_id(self) -> str:
        """Return the relayed ``x-kyobi-deviceid``, or a stable generated fallback."""
        if not self._kyobi_device_id:
            self._kyobi_device_id = secrets.token_hex(8)
        return self._kyobi_device_id

    async def store_participant_key(self, participant_key: str) -> None:
        """Cache a participant key fetched by the client's own profile bootstrap."""
        if participant_key:
            self._participant_key = participant_key


class TLifeRelayClient:
    """Duck-typed fetch client (``async_fetch_vehicles``) for the app-host relay mode.

    Chooses between the key-free ``data`` cache and the experimental ``token`` poll per
    the configured ``strategy`` (``auto`` prefers ``data`` and falls back to ``token``).
    """

    def __init__(
        self,
        session: Any,
        *,
        relay_url: str,
        strategy: str = RELAY_STRATEGY_AUTO,
        auth_token: str | None = None,
        pop_private_key_pem: str | None = None,
        kyobi_device_id: str | None = None,
        base_url: str | None = None,
        dashboard_endpoint: str | None = None,
        static_headers: dict[str, str] | None = None,
        timeout: float = 10.0,
        verify_ssl: bool = True,
    ) -> None:
        self._session = session
        self._relay_url = relay_url
        self._strategy = strategy if strategy in RELAY_STRATEGIES_SET else RELAY_STRATEGY_AUTO
        self._auth_token = auth_token
        self._pop_private_key_pem = pop_private_key_pem
        self._kyobi_device_id = kyobi_device_id
        self._base_url = base_url
        self._dashboard_endpoint = dashboard_endpoint
        self._static_headers = dict(static_headers or {})
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._token_client: Any = None

    async def async_fetch_vehicles(self) -> dict[str, Any]:
        """Return ``{vehicle_id: VehicleState}`` from the relay per the strategy."""
        from .api import SyncUpDriveConnectionError

        if self._strategy == RELAY_STRATEGY_DATA:
            return await self._fetch_from_data_cache(required=True)
        if self._strategy == RELAY_STRATEGY_TOKEN:
            return await self._fetch_via_token_poll()

        # auto: prefer the key-free data cache, fall back to the token poll.
        vehicles = await self._fetch_from_data_cache(required=False)
        if vehicles:
            return vehicles
        try:
            return await self._fetch_via_token_poll()
        except SyncUpDriveConnectionError:
            # Neither path produced data; report the cache state (the common case:
            # the app has not polled the dashboard yet).
            raise SyncUpDriveConnectionError(
                "App-host relay has no cached dashboard and the token poll returned "
                "nothing — open the T-Life app on the donor phone so it refreshes the "
                "vehicle, or set the relay strategy to 'data'"
            ) from None

    async def _fetch_from_data_cache(self, *, required: bool) -> dict[str, Any]:
        from .api import SyncUpDriveConnectionError
        from .tlife import map_dashboard

        payload = await async_fetch_relay_dashboard(
            self._session, self._relay_url, auth_token=self._auth_token, timeout=self._timeout
        )
        if payload is None:
            if required:
                raise SyncUpDriveConnectionError(
                    "App-host relay has no cached dashboard yet — open/refresh the "
                    "T-Life app on the donor phone so it fetches the vehicle"
                )
            return {}
        return map_dashboard(payload)

    async def _fetch_via_token_poll(self) -> dict[str, Any]:
        from .tlife import TLifeApiClient

        if self._token_client is None:
            auth = RelayAuthManager(
                relay_url=self._relay_url,
                pop_private_key_pem=self._pop_private_key_pem,
                auth_token=self._auth_token,
                kyobi_device_id=self._kyobi_device_id,
                timeout=self._timeout,
            )
            self._token_client = TLifeApiClient(
                self._session,
                auth,
                base_url=self._base_url or "",
                dashboard_endpoint=self._dashboard_endpoint or "",
                static_headers=self._static_headers,
                timeout=self._timeout,
                verify_ssl=self._verify_ssl,
            )
        return await self._token_client.async_fetch_vehicles()
