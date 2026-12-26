"""Authentication helpers for configurable T-Life API profiles."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import time
from typing import Any

from .const import AUTH_BEARER, AUTH_NONE, AUTH_OAUTH2_REFRESH, DEFAULT_REQUEST_TIMEOUT

try:
    import aiohttp
except ImportError:  # pragma: no cover - allows standalone unit tests without aiohttp
    aiohttp = None  # type: ignore[assignment]

TokenUpdateCallback = Callable[[str | None, str | None], Awaitable[None]]

# Refresh OAuth2 tokens slightly before expiry to avoid race conditions.
EXPIRY_SKEW_SECONDS = 60.0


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


class SyncUpDriveAuthManager:
    """Manage auth headers and optional OAuth2 token refresh."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        on_token_update: TokenUpdateCallback | None = None,
        timeout: float = DEFAULT_REQUEST_TIMEOUT,
        verify_ssl: bool = True,
    ) -> None:
        """Initialize the auth manager."""
        self._config = config
        self._on_token_update = on_token_update
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._refresh_lock = asyncio.Lock()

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
        """Return HTTP headers including Authorization when configured."""
        headers = dict(self._config.extra_headers)
        if self._config.mode in {AUTH_BEARER, AUTH_OAUTH2_REFRESH} and self._config.token:
            token = self._config.token.strip()
            if token.lower().startswith("bearer "):
                headers["Authorization"] = token
            else:
                headers["Authorization"] = f"Bearer {token}"
        return headers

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

        from .api import SyncUpDriveAuthError

        raise SyncUpDriveAuthError(f"Unsupported auth mode: {self._config.mode}")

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
