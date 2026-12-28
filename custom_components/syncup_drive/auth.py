"""Authentication helpers for configurable T-Life API profiles."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .const import (
    AUTH_BEARER,
    AUTH_NONE,
    AUTH_OAUTH2_REFRESH,
    AUTH_TLIFE_POP,
    DEFAULT_REQUEST_TIMEOUT,
    TLIFE_HDR_AUTHORIZATION,
    TLIFE_HDR_ORIGINATOR,
    TLIFE_HDR_SUBSCRIPTION_KEY,
)

try:
    import aiohttp
except ImportError:  # pragma: no cover - allows standalone unit tests without aiohttp
    aiohttp = None  # type: ignore[assignment]

TokenUpdateCallback = Callable[[str | None, str | None], Awaitable[None]]
AuthPersistCallback = Callable[[dict[str, Any]], Awaitable[None]]

# Refresh OAuth2 / id_tokens slightly before expiry to avoid race conditions.
EXPIRY_SKEW_SECONDS = 60.0
# Renew the 8-day DAT this long before it lapses (headless, no user action).
DAT_RENEW_SKEW_SECONDS = 12 * 3600.0


@dataclass
class AuthConfig:
    """Authentication settings for a configurable REST endpoint."""

    mode: str = AUTH_NONE
    token: str | None = None
    refresh_token: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    token_url: str | None = None
    scope: str | None = None
    expires_at: float | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)

    # --- T-Life sender-constrained (PoP) auth (mode == AUTH_TLIFE_POP) ---
    # The device RSA private key (PEM) used to sign per-request PoP tokens; it must
    # match the key registered via dat/v2/initRegistration and bound into the access
    # token's `cnf` claim. The originator token duplicates the access token in the
    # `x-auth-originator` header; subscription_key is the Apigee `x-subscription-key`.
    pop_private_key_pem: str | None = None
    originator_token: str | None = None
    subscription_key: str | None = None
    # Optional override of the signed-field order; defaults to pop.DEFAULT_EHTS_FIELDS.
    pop_ehts_fields: list[str] | None = None

    # --- Headless self-provisioning / refresh material (AUTH_TLIFE_POP) ---
    # With these present the manager mints its own credentials end-to-end: it
    # self-provisions an 8-day DAT (cnf-bound to ``pop_private_key_pem``) from the
    # MODP group-14 DH key below, then exchanges the user-seeded ``sso_session_id``
    # for the 1-hour id_token used as the API ``authorization``. All refreshes are
    # headless; only the initial ``sso_session_id`` + ``user_id`` come from a
    # user-completed T-Mobile ID login.
    dat: str | None = None
    dh_private_key_pem: str | None = None
    sso_session_id: str | None = None
    user_id: str | None = None
    dat_device_id: str | None = None
    dat_base_url: str | None = None
    # A 2nd RSA key (distinct from the PoP/``cnf`` key) that PS256-signs the
    # ``deviceAssertion`` for the nas/v1/app/auth ``swk`` upgrade. Generated once and
    # persisted; it is attestation material, not bound into the DAT ``cnf``.
    device_auth_private_key_pem: str | None = None

    # --- SyncUP data-call session identity (headless) ---
    # ``session_id`` is the ras/v3/token ``session_number`` response header (rolls with
    # each id_token mint). ``participant_key`` is the ``x-kyobi-participantkey`` returned
    # by the profile bootstrap; it is refetched whenever the session rolls. Both are
    # PoP-signed on every SyncUP data call. ``kyobi_device_id`` is a client-generated
    # 16-hex handle, stable for the life of the entry.
    session_id: str | None = None
    participant_key: str | None = None
    kyobi_device_id: str | None = None


class SyncUpDriveAuthManager:
    """Manage auth headers and optional OAuth2 token refresh."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        on_token_update: TokenUpdateCallback | None = None,
        on_auth_persist: AuthPersistCallback | None = None,
        timeout: float = DEFAULT_REQUEST_TIMEOUT,
        verify_ssl: bool = True,
    ) -> None:
        """Initialize the auth manager."""
        self._config = config
        self._on_token_update = on_token_update
        self._on_auth_persist = on_auth_persist
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._refresh_lock = asyncio.Lock()
        self._pop_signer: Any = None
        # For T-Life PoP mode, derive expiry from the access token so the
        # coordinator can trigger reauth before/when the ~8-day token lapses.
        if (
            self._config.mode == AUTH_TLIFE_POP
            and self._config.expires_at is None
            and self._config.token
        ):
            from .tlife_auth import decode_jwt_exp

            self._config.expires_at = decode_jwt_exp(self._config.token)

    @property
    def mode(self) -> str:
        """Return configured authentication mode."""
        return self._config.mode

    @property
    def can_refresh(self) -> bool:
        """Return True if OAuth2 refresh credentials are configured."""
        return (
            self._config.mode == AUTH_OAUTH2_REFRESH
            and bool(self._config.token_url)
            and bool(self._config.refresh_token)
        )

    @property
    def is_expired(self) -> bool:
        """Return True when the current token is expired or within skew window."""
        if self._config.expires_at is None:
            return False
        return time.time() >= (self._config.expires_at - EXPIRY_SKEW_SECONDS)

    @property
    def has_token(self) -> bool:
        """Return True if an access/bearer token is currently available."""
        return bool(self._config.token)

    def get_headers(self) -> dict[str, str]:
        """Return HTTP headers including Authorization when configured.

        For :data:`AUTH_TLIFE_POP` the access token is sent raw (no ``Bearer``
        prefix) in ``authorization`` and duplicated in ``x-auth-originator``, with
        the Apigee ``x-subscription-key``. The per-request PoP (``x-authorization``)
        is added separately by :meth:`build_pop_header`, which needs the final
        method/URL/header set.
        """
        headers = dict(self._config.extra_headers)
        if self._config.mode in {AUTH_BEARER, AUTH_OAUTH2_REFRESH} and self._config.token:
            token = self._config.token.strip()
            if token.lower().startswith("bearer "):
                headers["Authorization"] = token
            else:
                headers["Authorization"] = f"Bearer {token}"
        elif self._config.mode == AUTH_TLIFE_POP and self._config.token:
            token = self._config.token.strip()
            headers[TLIFE_HDR_AUTHORIZATION] = token
            headers[TLIFE_HDR_ORIGINATOR] = (self._config.originator_token or token).strip()
            if self._config.subscription_key:
                headers[TLIFE_HDR_SUBSCRIPTION_KEY] = self._config.subscription_key.strip()
        return headers

    def _get_pop_signer(self) -> Any:
        """Lazily build the PoP signer from the configured device key."""
        if self._pop_signer is None:
            if not self._config.pop_private_key_pem:
                from .api import SyncUpDriveAuthError

                raise SyncUpDriveAuthError(
                    "T-Life PoP auth requires a device private key (pop_private_key_pem)"
                )
            from .pop import PopSigner

            self._pop_signer = PopSigner.from_pem(self._config.pop_private_key_pem)
        return self._pop_signer

    def build_pop_header(
        self,
        method: str,
        uri: str,
        headers: dict[str, str],
        *,
        body: str = "",
        ehts_fields: list[str] | tuple[str, ...] | None = None,
    ) -> str | None:
        """Return the ``x-authorization`` PoP token for a request, or None.

        ``uri`` must be the request path including any query string; ``headers`` the
        (near-)final header set that will be sent, so signed values match the wire.
        ``body`` is the exact request body (for POST/PUT), which is folded into the
        PoP digest. ``ehts_fields`` overrides the signed header-name list for endpoints
        with a different set (e.g. the profile bootstrap); it must NOT include the
        synthetic trailer, which the signer appends per method/body. Returns None when
        not in T-Life PoP mode.
        """
        if self._config.mode != AUTH_TLIFE_POP:
            return None
        signer = self._get_pop_signer()
        fields = ehts_fields if ehts_fields is not None else self._config.pop_ehts_fields
        return signer.sign(
            method, uri, headers, body=body, ehts_fields=list(fields) if fields else None
        )

    @property
    def syncup_session_id(self) -> str | None:
        """The current SyncUP ``session-id`` (ras ``session_number``), if minted."""
        return self._config.session_id

    @property
    def participant_key(self) -> str | None:
        """The cached ``x-kyobi-participantkey`` for the current session, if fetched."""
        return self._config.participant_key

    async def ensure_kyobi_device_id(self) -> str:
        """Return the stable client ``x-kyobi-deviceid`` (16-hex), generating once."""
        if not self._config.kyobi_device_id:
            import secrets

            self._config.kyobi_device_id = secrets.token_hex(8)
            await self._persist_auth({"kyobi_device_id": self._config.kyobi_device_id})
        return self._config.kyobi_device_id

    async def store_participant_key(self, participant_key: str) -> None:
        """Cache + persist the ``x-kyobi-participantkey`` from the profile bootstrap."""
        if participant_key and participant_key != self._config.participant_key:
            self._config.participant_key = participant_key
            await self._persist_auth({"participant_key": participant_key})

    async def async_get_access_token(self, session: Any) -> str | None:
        """Return a valid access token, refreshing first if expired."""
        if self._config.mode == AUTH_NONE:
            return None

        if self._config.mode == AUTH_BEARER:
            if not self._config.token:
                from .api import SyncUpDriveAuthError

                raise SyncUpDriveAuthError("Bearer auth mode requires a token")
            return self._config.token

        if self._config.mode == AUTH_OAUTH2_REFRESH:
            if not self._config.token or self.is_expired:
                return await self.async_refresh_token(session)
            return self._config.token

        if self._config.mode == AUTH_TLIFE_POP:
            from .api import SyncUpDriveAuthError

            if self._config.token and not self.is_expired:
                return self._config.token
            # Headless path: mint/renew the id_token ourselves from the stored DAT +
            # sso_session (self-provisioning a new DAT first if it is near expiry).
            if self._can_self_refresh:
                return await self._async_refresh_tlife_pop(session)
            if not self._config.token:
                raise SyncUpDriveAuthError("T-Life PoP auth requires an access token")
            if self.is_expired:
                raise SyncUpDriveAuthError(
                    "T-Life id_token has expired and no self-provisioning material "
                    "(sso_session_id/user_id/device keys) is configured; re-authenticate "
                    "to supply a fresh sso_session from a current login"
                )
            return self._config.token

        from .api import SyncUpDriveAuthError

        raise SyncUpDriveAuthError(f"Unsupported auth mode: {self._config.mode}")

    @property
    def _can_self_refresh(self) -> bool:
        """True when enough material is stored to mint id_tokens headlessly."""
        c = self._config
        return bool(
            c.mode == AUTH_TLIFE_POP
            and c.sso_session_id
            and c.user_id
            and c.pop_private_key_pem
            and c.dh_private_key_pem
            and c.dat_base_url
        )

    async def _async_refresh_tlife_pop(self, session: Any) -> str:
        """Self-provision/renew the DAT as needed, then mint a fresh 1-hour id_token."""
        from .api import SyncUpDriveAuthError
        from .tlife_auth import (
            async_mint_id_token,
            async_nas_app_auth,
            decode_jwt_exp,
            token_seconds_remaining,
        )
        from .tlife_dat import (
            DatProvisionError,
            DeviceKeyMaterial,
            self_provision_dat,
        )

        async with self._refresh_lock:
            if self._config.token and not self.is_expired:
                return self._config.token

            base_url = str(self._config.dat_base_url)
            try:
                key_material = DeviceKeyMaterial.from_pems(
                    self._config.pop_private_key_pem,  # type: ignore[arg-type]
                    self._config.dh_private_key_pem,  # type: ignore[arg-type]
                )
            except DatProvisionError as err:
                raise SyncUpDriveAuthError(
                    f"Stored device key material is unusable: {err}"
                ) from err

            # 1. Ensure a live DAT (self-provision when missing / near expiry).
            dat = self._config.dat
            dat_remaining = token_seconds_remaining(dat) if dat else None
            persisted: dict[str, Any] = {}
            if not dat or (
                dat_remaining is not None and dat_remaining < DAT_RENEW_SKEW_SECONDS
            ):
                try:
                    result = await self_provision_dat(
                        session,
                        base_url,
                        key_material,
                        device_id_b64=self._config.dat_device_id,
                    )
                except DatProvisionError as err:
                    raise SyncUpDriveAuthError(
                        f"DAT self-provisioning failed: {err}"
                    ) from err
                dat = result.dat
                self._config.dat = dat
                self._config.dat_device_id = result.device_id_b64
                persisted["dat"] = dat
                persisted["dat_device_id"] = result.device_id_b64

            # 2. Mint a fresh 1-hour id_token from the sso_session.
            try:
                minted = await async_mint_id_token(
                    session,
                    base_url,
                    dat=str(dat),
                    device_id_b64=str(self._config.dat_device_id),
                    user_id=str(self._config.user_id),
                    sso_session_id=str(self._config.sso_session_id),
                    rsa_private_key=key_material.rsa_private,
                )
            except (RuntimeError, ValueError) as err:
                raise SyncUpDriveAuthError(
                    f"id_token refresh via ras/v3/token failed: {err}"
                ) from err

            # 3. Upgrade to the device-key-attested (swk) id_token the SyncUP API
            #    requires; the raw ras/v3/token token is rejected 401 on data calls.
            #    Ensure a persistent device-auth key (2nd RSA key) for the assertion.
            from .pop import generate_device_key, load_private_key, private_key_to_pem

            device_auth_pem = self._config.device_auth_private_key_pem
            if not device_auth_pem:
                device_auth_pem = private_key_to_pem(generate_device_key())
                self._config.device_auth_private_key_pem = device_auth_pem
                persisted["device_auth_private_key_pem"] = device_auth_pem
            try:
                device_auth_key = load_private_key(device_auth_pem)
                swk_token = await async_nas_app_auth(
                    session,
                    base_url,
                    dat=str(dat),
                    device_id_b64=str(self._config.dat_device_id),
                    rsa_private_key=key_material.rsa_private,
                    device_auth_private_key=device_auth_key,
                    user_id=str(minted.user_id or self._config.user_id),
                    msisdn=str(minted.msisdn or ""),
                    ban=str(minted.ban or ""),
                    session_jwt=str(minted.session_jwt or ""),
                )
            except (RuntimeError, ValueError) as err:
                raise SyncUpDriveAuthError(
                    f"id_token swk upgrade via nas/v1/app/auth failed: {err}"
                ) from err

            self._config.token = swk_token
            self._config.originator_token = swk_token
            self._config.sso_session_id = minted.sso_session_id
            self._config.expires_at = decode_jwt_exp(swk_token)
            self._pop_signer = None  # rebuilt lazily (key unchanged, but be safe)
            persisted.update(
                {
                    "token": swk_token,
                    "originator_token": swk_token,
                    "sso_session_id": minted.sso_session_id,
                }
            )
            # The SyncUP ``session-id`` rolls with each mint; adopt the new
            # ``session_number`` and drop the (in-memory) participant key so the client
            # refetches it against the fresh session on the next poll. participant_key
            # is ephemeral session state — intentionally not persisted.
            if minted.session_number and minted.session_number != self._config.session_id:
                self._config.session_id = minted.session_number
                self._config.participant_key = None
                persisted["session_id"] = minted.session_number
            await self._persist_auth(persisted)
            return self._config.token

    async def _persist_auth(self, fields: dict[str, Any]) -> None:
        """Persist refreshed auth material via the configured callbacks."""
        if not fields:
            return
        if self._on_auth_persist is not None:
            await self._on_auth_persist(fields)
        elif self._on_token_update is not None and "token" in fields:
            await self._on_token_update(fields.get("token"), None)

    async def async_refresh_token(self, session: Any) -> str:
        """Refresh the OAuth2 access token using the configured token_url."""
        from .api import SyncUpDriveAuthError, SyncUpDriveConnectionError

        if not self.can_refresh:
            raise SyncUpDriveAuthError(
                "OAuth2 token refresh requires token_url and refresh_token"
            )

        async with self._refresh_lock:
            token_url = (self._config.token_url or "").strip()
            if not token_url.startswith(("http://", "https://")):
                raise SyncUpDriveAuthError(
                    "OAuth2 token_url must be a valid http(s) URL"
                )

            payload: dict[str, str] = {
                "grant_type": "refresh_token",
                "refresh_token": self._config.refresh_token or "",
            }
            if self._config.client_id:
                payload["client_id"] = self._config.client_id
            if self._config.client_secret:
                payload["client_secret"] = self._config.client_secret
            if self._config.scope:
                payload["scope"] = self._config.scope

            request_kwargs: dict[str, Any] = {
                "data": payload,
                "headers": {"Accept": "application/json"},
            }
            if aiohttp is not None:
                request_kwargs["timeout"] = aiohttp.ClientTimeout(total=self._timeout)
                if not self._verify_ssl:
                    request_kwargs["ssl"] = False

            try:
                async with session.post(token_url, **request_kwargs) as response:
                    status = response.status
                    try:
                        body = await response.json(content_type=None)
                    except (ValueError, TypeError) as err:
                        raise SyncUpDriveAuthError(
                            f"Token endpoint returned non-JSON response (HTTP {status})"
                        ) from err
            except SyncUpDriveAuthError:
                raise
            except TimeoutError as err:
                raise SyncUpDriveConnectionError(
                    "Timed out refreshing OAuth2 token"
                ) from err
            except Exception as err:
                if aiohttp is not None and isinstance(err, aiohttp.ClientError):
                    raise SyncUpDriveConnectionError(
                        f"Network error refreshing OAuth2 token: {err}"
                    ) from err
                raise SyncUpDriveConnectionError(
                    f"Unexpected error refreshing OAuth2 token: {err}"
                ) from err

            if status in {400, 401, 403}:
                err_desc = ""
                if isinstance(body, dict):
                    err_desc = str(
                        body.get("error_description") or body.get("error") or ""
                    ).strip()
                suffix = f": {err_desc}" if err_desc else ""
                raise SyncUpDriveAuthError(
                    f"OAuth2 token refresh rejected (HTTP {status}){suffix}"
                )
            if status >= 400:
                raise SyncUpDriveConnectionError(
                    f"OAuth2 token endpoint returned HTTP {status}"
                )
            if not isinstance(body, dict):
                raise SyncUpDriveAuthError("OAuth2 token response must be a JSON object")

            access_token = body.get("access_token")
            if not isinstance(access_token, str) or not access_token.strip():
                raise SyncUpDriveAuthError(
                    "OAuth2 token response missing 'access_token'"
                )

            self._config.token = access_token.strip()
            new_refresh = body.get("refresh_token")
            if isinstance(new_refresh, str) and new_refresh.strip():
                self._config.refresh_token = new_refresh.strip()

            expires_in = body.get("expires_in")
            if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool):
                self._config.expires_at = time.time() + float(expires_in)
            elif isinstance(expires_in, str):
                try:
                    self._config.expires_at = time.time() + float(expires_in.strip())
                except ValueError:
                    self._config.expires_at = None
            else:
                self._config.expires_at = None

            if self._on_token_update is not None:
                await self._on_token_update(
                    self._config.token, self._config.refresh_token
                )

            return self._config.token

    def update_tokens(
        self,
        *,
        token: str | None = None,
        refresh_token: str | None = None,
        expires_at: float | None = None,
    ) -> None:
        """Update in-memory token values."""
        if token is not None:
            self._config.token = token
        if refresh_token is not None:
            self._config.refresh_token = refresh_token
        if expires_at is not None:
            self._config.expires_at = expires_at
