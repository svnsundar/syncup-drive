"""Config flow and options flow for the T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

import json
from typing import Any

import voluptuous as vol
from homeassistant.components import webhook
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import (
    SyncUpDriveApiClient,
    SyncUpDriveAuthError,
    SyncUpDriveConnectionError,
    SyncUpDriveMappingError,
    load_endpoint_profile_from_file,
)
from .auth import AuthConfig, SyncUpDriveAuthManager
from .const import (
    AUTH_BEARER,
    AUTH_MODES,
    AUTH_NONE,
    AUTH_OAUTH2_REFRESH,
    AUTH_TLIFE_POP,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_CLIENT_ID,
    CONF_CLIENT_SECRET,
    CONF_DEMO_SIMULATE,
    CONF_DH_PRIVATE_KEY,
    CONF_ENDPOINT_PROFILE,
    CONF_ENDPOINT_PROFILE_PATH,
    CONF_HEADERS,
    CONF_HTTP_METHOD,
    CONF_MODE,
    CONF_NAME,
    CONF_ORIGINATOR_TOKEN,
    CONF_POP_PRIVATE_KEY,
    CONF_REDACT_COORDINATES,
    CONF_REFRESH_TOKEN,
    CONF_REQUEST_TIMEOUT,
    CONF_SCAN_INTERVAL,
    CONF_SSO_SESSION_ID,
    CONF_SUBSCRIPTION_KEY,
    CONF_TOKEN,
    CONF_TOKEN_SCOPE,
    CONF_TOKEN_URL,
    CONF_USER_ID,
    CONF_VEHICLES_ENDPOINT,
    CONF_VERIFY_SSL,
    CONF_WEBHOOK_ID,
    CONF_WEBHOOK_SECRET,
    DEFAULT_DEMO_SIMULATE,
    DEFAULT_ENDPOINT_PROFILE,
    DEFAULT_HTTP_METHOD,
    DEFAULT_NAME,
    DEFAULT_REDACT_COORDINATES,
    DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
    HTTP_METHODS,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
    MODE_DEMO,
    MODE_TLIFE_API,
    MODE_WEBHOOK,
    OPERATING_MODES,
)


def _validate_json_object_str(raw: str | None) -> dict[str, Any]:
    """Validate and parse an optional JSON object string."""
    text = (raw or "").strip()
    if not text:
        return {}
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Must be a JSON object")
    return parsed


def _is_valid_http_url(url: str | None) -> bool:
    """Return True if url is a non-empty http(s) URL."""
    cleaned = (url or "").strip()
    return cleaned.startswith(("http://", "https://")) and len(cleaned) > 10


def _scan_interval_selector() -> NumberSelector:
    """Build a reusable polling interval selector."""
    return NumberSelector(
        NumberSelectorConfig(
            min=MIN_SCAN_INTERVAL,
            max=MAX_SCAN_INTERVAL,
            step=5,
            unit_of_measurement="s",
            mode=NumberSelectorMode.BOX,
        )
    )


def _multiline_text_selector() -> TextSelector:
    """Build a multiline text selector for JSON inputs."""
    return TextSelector(TextSelectorConfig(multiline=True))


def _password_selector() -> TextSelector:
    """Build a masked password text selector."""
    return TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


class SyncUpDriveConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for T-Mobile SyncUP DRIVE."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize multi-step config flow state."""
        self._pending_data: dict[str, Any] = {}
        self._reauth_entry: ConfigEntry | None = None

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> SyncUpDriveOptionsFlow:
        """Return the options flow handler."""
        return SyncUpDriveOptionsFlow()

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 1: Select operating mode."""
        if user_input is not None:
            mode = user_input[CONF_MODE]
            self._pending_data = {CONF_MODE: mode}
            if mode == MODE_DEMO:
                return await self.async_step_demo()
            if mode == MODE_WEBHOOK:
                return await self.async_step_webhook()
            return await self.async_step_tlife_api()

        schema = vol.Schema(
            {
                vol.Required(CONF_MODE, default=MODE_DEMO): SelectSelector(
                    SelectSelectorConfig(
                        options=OPERATING_MODES,
                        mode=SelectSelectorMode.LIST,
                        translation_key="operating_mode",
                    )
                )
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema)

    async def async_step_demo(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure built-in demo vehicle mode."""
        if user_input is not None:
            title = (user_input.get(CONF_NAME) or f"{DEFAULT_NAME} (Demo)").strip()
            data = {
                CONF_MODE: MODE_DEMO,
                CONF_NAME: title,
                CONF_DEMO_SIMULATE: bool(
                    user_input.get(CONF_DEMO_SIMULATE, DEFAULT_DEMO_SIMULATE)
                ),
                CONF_SCAN_INTERVAL: int(
                    user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
                ),
                CONF_REDACT_COORDINATES: bool(
                    user_input.get(CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES)
                ),
            }
            return self.async_create_entry(title=title, data=data)

        schema = vol.Schema(
            {
                vol.Optional(CONF_NAME, default=f"{DEFAULT_NAME} (Demo)"): TextSelector(),
                vol.Optional(
                    CONF_DEMO_SIMULATE, default=DEFAULT_DEMO_SIMULATE
                ): BooleanSelector(),
                vol.Optional(
                    CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                ): _scan_interval_selector(),
                vol.Optional(
                    CONF_REDACT_COORDINATES, default=DEFAULT_REDACT_COORDINATES
                ): BooleanSelector(),
            }
        )
        return self.async_show_form(step_id="demo", data_schema=schema)

    async def async_step_webhook(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure push-only webhook mode."""
        if user_input is not None:
            title = (user_input.get(CONF_NAME) or f"{DEFAULT_NAME} (Webhook)").strip()
            webhook_id = (user_input.get(CONF_WEBHOOK_ID) or "").strip()
            if not webhook_id:
                webhook_id = webhook.async_generate_id()
            data = {
                CONF_MODE: MODE_WEBHOOK,
                CONF_NAME: title,
                CONF_WEBHOOK_ID: webhook_id,
                CONF_WEBHOOK_SECRET: (user_input.get(CONF_WEBHOOK_SECRET) or "").strip(),
                CONF_REDACT_COORDINATES: bool(
                    user_input.get(CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES)
                ),
            }
            await self.async_set_unique_id(f"webhook_{webhook_id}")
            self._abort_if_unique_id_configured()
            return self.async_create_entry(
                title=title,
                data=data,
                description_placeholders={"webhook_id": webhook_id},
            )

        schema = vol.Schema(
            {
                vol.Optional(
                    CONF_NAME, default=f"{DEFAULT_NAME} (Webhook)"
                ): TextSelector(),
                vol.Optional(CONF_WEBHOOK_ID, default=""): TextSelector(),
                vol.Optional(CONF_WEBHOOK_SECRET, default=""): _password_selector(),
                vol.Optional(
                    CONF_REDACT_COORDINATES, default=DEFAULT_REDACT_COORDINATES
                ): BooleanSelector(),
            }
        )
        return self.async_show_form(step_id="webhook", data_schema=schema)

    async def async_step_tlife_api(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure custom REST API endpoint and JSON-path profile."""
        errors: dict[str, str] = {}

        if user_input is not None:
            base_url = (user_input.get(CONF_BASE_URL) or "").strip()
            headers_str = (user_input.get(CONF_HEADERS) or "").strip()
            profile_str = (user_input.get(CONF_ENDPOINT_PROFILE) or "").strip()
            profile_path = (user_input.get(CONF_ENDPOINT_PROFILE_PATH) or "").strip()

            if not _is_valid_http_url(base_url):
                errors[CONF_BASE_URL] = "invalid_url"

            if headers_str:
                try:
                    _validate_json_object_str(headers_str)
                except ValueError:
                    errors[CONF_HEADERS] = "invalid_json"

            resolved_profile: dict[str, Any] = dict(DEFAULT_ENDPOINT_PROFILE)
            if profile_path:
                try:
                    resolved_profile = await self.hass.async_add_executor_job(
                        load_endpoint_profile_from_file, profile_path
                    )
                except SyncUpDriveMappingError:
                    errors[CONF_ENDPOINT_PROFILE_PATH] = "invalid_profile"
            elif profile_str:
                try:
                    resolved_profile = _validate_json_object_str(profile_str)
                except ValueError:
                    errors[CONF_ENDPOINT_PROFILE] = "invalid_json"

            if not errors:
                title = (user_input.get(CONF_NAME) or f"{DEFAULT_NAME} (API)").strip()
                self._pending_data.update(
                    {
                        CONF_MODE: MODE_TLIFE_API,
                        CONF_NAME: title,
                        CONF_BASE_URL: base_url,
                        CONF_VEHICLES_ENDPOINT: (
                            user_input.get(CONF_VEHICLES_ENDPOINT) or ""
                        ).strip(),
                        CONF_HTTP_METHOD: str(
                            user_input.get(CONF_HTTP_METHOD, DEFAULT_HTTP_METHOD)
                        ).upper(),
                        CONF_AUTH_MODE: str(user_input.get(CONF_AUTH_MODE, AUTH_NONE)),
                        CONF_SCAN_INTERVAL: int(
                            user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
                        ),
                        CONF_REQUEST_TIMEOUT: DEFAULT_REQUEST_TIMEOUT,
                        CONF_VERIFY_SSL: bool(
                            user_input.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
                        ),
                        CONF_HEADERS: headers_str,
                        CONF_ENDPOINT_PROFILE_PATH: profile_path,
                        CONF_ENDPOINT_PROFILE: (
                            json.dumps(resolved_profile, indent=2)
                            if not profile_path
                            else profile_str
                        ),
                        CONF_REDACT_COORDINATES: bool(
                            user_input.get(
                                CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES
                            )
                        ),
                    }
                )
                if self._pending_data[CONF_AUTH_MODE] != AUTH_NONE:
                    return await self.async_step_tlife_auth()
                return await self._async_validate_and_create_tlife_entry()

        schema = vol.Schema(
            {
                vol.Optional(CONF_NAME, default=f"{DEFAULT_NAME} (API)"): TextSelector(),
                vol.Required(CONF_BASE_URL, default=""): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.URL)
                ),
                vol.Optional(CONF_VEHICLES_ENDPOINT, default=""): TextSelector(),
                vol.Optional(
                    CONF_HTTP_METHOD, default=DEFAULT_HTTP_METHOD
                ): SelectSelector(
                    SelectSelectorConfig(
                        options=HTTP_METHODS, mode=SelectSelectorMode.DROPDOWN
                    )
                ),
                vol.Optional(CONF_AUTH_MODE, default=AUTH_NONE): SelectSelector(
                    SelectSelectorConfig(
                        options=AUTH_MODES,
                        mode=SelectSelectorMode.DROPDOWN,
                        translation_key="auth_mode",
                    )
                ),
                vol.Optional(CONF_ENDPOINT_PROFILE_PATH, default=""): TextSelector(),
                vol.Optional(
                    CONF_ENDPOINT_PROFILE,
                    default=json.dumps(DEFAULT_ENDPOINT_PROFILE, indent=2),
                ): _multiline_text_selector(),
                vol.Optional(CONF_HEADERS, default=""): _multiline_text_selector(),
                vol.Optional(
                    CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                ): _scan_interval_selector(),
                vol.Optional(
                    CONF_VERIFY_SSL, default=DEFAULT_VERIFY_SSL
                ): BooleanSelector(),
                vol.Optional(
                    CONF_REDACT_COORDINATES, default=DEFAULT_REDACT_COORDINATES
                ): BooleanSelector(),
            }
        )
        return self.async_show_form(
            step_id="tlife_api", data_schema=schema, errors=errors
        )

    async def async_step_tlife_auth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Collect bearer or OAuth2 refresh credentials and validate connectivity."""
        auth_mode = self._pending_data.get(CONF_AUTH_MODE, AUTH_BEARER)
        errors: dict[str, str] = {}

        if auth_mode == AUTH_TLIFE_POP:
            return await self._async_step_tlife_pop(user_input)

        if user_input is not None:
            token = (user_input.get(CONF_TOKEN) or "").strip()
            refresh_token = (user_input.get(CONF_REFRESH_TOKEN) or "").strip()
            token_url = (user_input.get(CONF_TOKEN_URL) or "").strip()

            if auth_mode == AUTH_BEARER and not token:
                errors[CONF_TOKEN] = "missing_token"
            elif auth_mode == AUTH_OAUTH2_REFRESH:
                if not _is_valid_http_url(token_url):
                    errors[CONF_TOKEN_URL] = "invalid_url"
                if not refresh_token:
                    errors[CONF_REFRESH_TOKEN] = "missing_token"

            if not errors:
                self._pending_data.update(
                    {
                        CONF_TOKEN: token,
                        CONF_REFRESH_TOKEN: refresh_token,
                        CONF_TOKEN_URL: token_url,
                        CONF_CLIENT_ID: (user_input.get(CONF_CLIENT_ID) or "").strip(),
                        CONF_CLIENT_SECRET: (
                            user_input.get(CONF_CLIENT_SECRET) or ""
                        ).strip(),
                        CONF_TOKEN_SCOPE: (
                            user_input.get(CONF_TOKEN_SCOPE) or ""
                        ).strip(),
                    }
                )
                return await self._async_validate_and_create_tlife_entry()

        if auth_mode == AUTH_OAUTH2_REFRESH:
            schema = vol.Schema(
                {
                    vol.Required(CONF_TOKEN_URL, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.URL)
                    ),
                    vol.Required(CONF_REFRESH_TOKEN, default=""): _password_selector(),
                    vol.Optional(CONF_TOKEN, default=""): _password_selector(),
                    vol.Optional(CONF_CLIENT_ID, default=""): TextSelector(),
                    vol.Optional(CONF_CLIENT_SECRET, default=""): _password_selector(),
                    vol.Optional(CONF_TOKEN_SCOPE, default=""): TextSelector(),
                }
            )
        else:
            schema = vol.Schema(
                {
                    vol.Required(CONF_TOKEN, default=""): _password_selector(),
                }
            )

        return self.async_show_form(
            step_id="tlife_auth", data_schema=schema, errors=errors
        )

    async def _async_step_tlife_pop(
        self, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        """Collect T-Life sender-constrained (PoP) auth material.

        Two ways to authenticate:

        * **Self-provision (phone-free, recommended):** supply ``sso_session_id`` +
          ``user_id`` from a completed T-Mobile ID login. A fresh RSA PoP key and
          MODP group-14 DH key are generated and stored; the coordinator's first
          refresh self-provisions an 8-day DAT (``cnf``-bound to the RSA key) and
          mints the 1-hour API id_token headlessly, renewing both forever after.
        * **Manual token:** paste a current ``cnf``-bound id_token (and its device
          key PEM). Useful for a one-off, but it cannot be refreshed without an
          ``sso_session``.

        No live call is made here; the coordinator's first refresh surfaces any auth
        error. The subscription key and originator token are optional.
        """
        errors: dict[str, str] = {}

        if user_input is not None:
            token = (user_input.get(CONF_TOKEN) or "").strip()
            sso = (user_input.get(CONF_SSO_SESSION_ID) or "").strip()
            user_id = (user_input.get(CONF_USER_ID) or "").strip()
            pem = (user_input.get(CONF_POP_PRIVATE_KEY) or "").strip()

            if not token and not (sso and user_id):
                # Need either a ready token or the seed for self-provisioning.
                errors["base"] = "need_token_or_sso"
            if pem:
                from .pop import PopSigningError, load_private_key

                try:
                    load_private_key(pem)
                except PopSigningError:
                    errors[CONF_POP_PRIVATE_KEY] = "invalid_key"

            if not errors:
                # Generate the device keypairs when self-provisioning (or whenever a
                # PoP key was not supplied): RSA for PoP/cnf + DH for Device_PK.
                from .tlife_dat import DeviceKeyMaterial

                key_material = DeviceKeyMaterial.generate()
                rsa_pem, dh_pem = key_material.to_pems()
                if pem:
                    # Caller supplied the PoP key explicitly; keep it, pair a DH key.
                    rsa_pem = pem
                self._pending_data.update(
                    {
                        CONF_TOKEN: token,
                        CONF_ORIGINATOR_TOKEN: (
                            user_input.get(CONF_ORIGINATOR_TOKEN) or ""
                        ).strip(),
                        CONF_SUBSCRIPTION_KEY: (
                            user_input.get(CONF_SUBSCRIPTION_KEY) or ""
                        ).strip(),
                        CONF_SSO_SESSION_ID: sso,
                        CONF_USER_ID: user_id,
                        CONF_POP_PRIVATE_KEY: rsa_pem,
                        CONF_DH_PRIVATE_KEY: dh_pem,
                    }
                )
                return self.async_create_entry(
                    title=self._pending_data.get(CONF_NAME, f"{DEFAULT_NAME} (API)"),
                    data=dict(self._pending_data),
                )

        schema = vol.Schema(
            {
                vol.Optional(CONF_SSO_SESSION_ID, default=""): _password_selector(),
                vol.Optional(CONF_USER_ID, default=""): _password_selector(),
                vol.Optional(CONF_TOKEN, default=""): _password_selector(),
                vol.Optional(CONF_ORIGINATOR_TOKEN, default=""): _password_selector(),
                vol.Optional(CONF_SUBSCRIPTION_KEY, default=""): _password_selector(),
                vol.Optional(CONF_POP_PRIVATE_KEY, default=""): _multiline_text_selector(),
            }
        )
        return self.async_show_form(
            step_id="tlife_auth", data_schema=schema, errors=errors
        )

    async def _async_validate_and_create_tlife_entry(self) -> ConfigFlowResult:
        """Test API connectivity and create the config entry if valid."""
        errors: dict[str, str] = {}
        data = self._pending_data
        verify_ssl = bool(data.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
        headers = _validate_json_object_str(data.get(CONF_HEADERS))

        profile_path = (data.get(CONF_ENDPOINT_PROFILE_PATH) or "").strip()
        if profile_path:
            try:
                profile = await self.hass.async_add_executor_job(
                    load_endpoint_profile_from_file, profile_path
                )
            except SyncUpDriveMappingError:
                return self.async_show_form(
                    step_id="tlife_api",
                    errors={"base": "invalid_profile"},
                )
        else:
            try:
                profile = _validate_json_object_str(data.get(CONF_ENDPOINT_PROFILE))
            except ValueError:
                return self.async_show_form(
                    step_id="tlife_api",
                    errors={"base": "invalid_json"},
                )

        auth_manager = SyncUpDriveAuthManager(
            AuthConfig(
                mode=data.get(CONF_AUTH_MODE, AUTH_NONE),
                token=data.get(CONF_TOKEN) or None,
                refresh_token=data.get(CONF_REFRESH_TOKEN) or None,
                client_id=data.get(CONF_CLIENT_ID) or None,
                client_secret=data.get(CONF_CLIENT_SECRET) or None,
                token_url=data.get(CONF_TOKEN_URL) or None,
                scope=data.get(CONF_TOKEN_SCOPE) or None,
            ),
            timeout=DEFAULT_REQUEST_TIMEOUT,
            verify_ssl=verify_ssl,
        )
        session = async_get_clientsession(self.hass, verify_ssl=verify_ssl)
        client = SyncUpDriveApiClient(
            session,
            base_url=data[CONF_BASE_URL],
            vehicles_endpoint=data.get(CONF_VEHICLES_ENDPOINT, ""),
            auth_manager=auth_manager,
            headers=headers,
            endpoint_profile=profile or dict(DEFAULT_ENDPOINT_PROFILE),
            http_method=data.get(CONF_HTTP_METHOD, DEFAULT_HTTP_METHOD),
            timeout=DEFAULT_REQUEST_TIMEOUT,
            verify_ssl=verify_ssl,
        )

        try:
            await client.async_test_connection()
        except SyncUpDriveAuthError:
            errors["base"] = "invalid_auth"
        except SyncUpDriveMappingError:
            errors["base"] = "invalid_profile"
        except SyncUpDriveConnectionError:
            errors["base"] = "cannot_connect"

        if errors:
            step_id = (
                "tlife_auth"
                if data.get(CONF_AUTH_MODE, AUTH_NONE) != AUTH_NONE
                else "tlife_api"
            )
            return self.async_show_form(step_id=step_id, errors=errors)

        return self.async_create_entry(
            title=data.get(CONF_NAME, f"{DEFAULT_NAME} (API)"),
            data=dict(data),
        )

    async def async_step_reauth(
        self, entry_data: dict[str, Any]
    ) -> ConfigFlowResult:
        """Handle re-authentication when API credentials expire."""
        self._reauth_entry = self.hass.config_entries.async_get_entry(
            self.context["entry_id"]
        )
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Prompt user for updated API credentials."""
        assert self._reauth_entry is not None
        auth_mode = self._reauth_entry.data.get(CONF_AUTH_MODE, AUTH_BEARER)
        errors: dict[str, str] = {}

        if user_input is not None:
            new_data = dict(self._reauth_entry.data)
            if CONF_TOKEN in user_input:
                new_data[CONF_TOKEN] = (user_input[CONF_TOKEN] or "").strip()
            if CONF_REFRESH_TOKEN in user_input:
                new_data[CONF_REFRESH_TOKEN] = (
                    user_input[CONF_REFRESH_TOKEN] or ""
                ).strip()
            if user_input.get(CONF_SSO_SESSION_ID):
                new_data[CONF_SSO_SESSION_ID] = user_input[CONF_SSO_SESSION_ID].strip()
            if not new_data.get(CONF_TOKEN) and not new_data.get(CONF_REFRESH_TOKEN):
                errors["base"] = "missing_token"
            else:
                self.hass.config_entries.async_update_entry(
                    self._reauth_entry, data=new_data
                )
                await self.hass.config_entries.async_reload(self._reauth_entry.entry_id)
                return self.async_abort(reason="reauth_successful")

        if auth_mode == AUTH_OAUTH2_REFRESH:
            schema = vol.Schema(
                {
                    vol.Optional(CONF_REFRESH_TOKEN, default=""): _password_selector(),
                    vol.Optional(CONF_TOKEN, default=""): _password_selector(),
                }
            )
        elif auth_mode == AUTH_TLIFE_POP:
            schema = vol.Schema(
                {
                    vol.Required(CONF_TOKEN, default=""): _password_selector(),
                    vol.Optional(CONF_SSO_SESSION_ID, default=""): _password_selector(),
                }
            )
        else:
            schema = vol.Schema(
                {
                    vol.Required(CONF_TOKEN, default=""): _password_selector(),
                }
            )
        return self.async_show_form(
            step_id="reauth_confirm", data_schema=schema, errors=errors
        )


class SyncUpDriveOptionsFlow(OptionsFlow):
    """Handle options updates for an existing SyncUP DRIVE config entry."""

    def _current(self, key: str, default: Any = None) -> Any:
        """Return current option or config data value."""
        if key in self.config_entry.options:
            return self.config_entry.options[key]
        return self.config_entry.data.get(key, default)

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Display mode-appropriate options form."""
        mode = self._current(CONF_MODE, MODE_DEMO)
        errors: dict[str, str] = {}

        if user_input is not None:
            if mode == MODE_TLIFE_API:
                base_url = (user_input.get(CONF_BASE_URL) or "").strip()
                if not _is_valid_http_url(base_url):
                    errors[CONF_BASE_URL] = "invalid_url"
                headers_str = (user_input.get(CONF_HEADERS) or "").strip()
                if headers_str:
                    try:
                        _validate_json_object_str(headers_str)
                    except ValueError:
                        errors[CONF_HEADERS] = "invalid_json"
                profile_str = (user_input.get(CONF_ENDPOINT_PROFILE) or "").strip()
                if profile_str:
                    try:
                        _validate_json_object_str(profile_str)
                    except ValueError:
                        errors[CONF_ENDPOINT_PROFILE] = "invalid_json"

            if not errors:
                return self.async_create_entry(title="", data=dict(user_input))

        if mode == MODE_DEMO:
            schema = vol.Schema(
                {
                    vol.Optional(
                        CONF_DEMO_SIMULATE,
                        default=bool(
                            self._current(CONF_DEMO_SIMULATE, DEFAULT_DEMO_SIMULATE)
                        ),
                    ): BooleanSelector(),
                    vol.Optional(
                        CONF_SCAN_INTERVAL,
                        default=int(
                            self._current(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
                        ),
                    ): _scan_interval_selector(),
                    vol.Optional(
                        CONF_REDACT_COORDINATES,
                        default=bool(
                            self._current(
                                CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES
                            )
                        ),
                    ): BooleanSelector(),
                }
            )
        elif mode == MODE_WEBHOOK:
            schema = vol.Schema(
                {
                    vol.Optional(
                        CONF_WEBHOOK_SECRET,
                        default=str(self._current(CONF_WEBHOOK_SECRET, "") or ""),
                    ): _password_selector(),
                    vol.Optional(
                        CONF_REDACT_COORDINATES,
                        default=bool(
                            self._current(
                                CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES
                            )
                        ),
                    ): BooleanSelector(),
                }
            )
        else:
            schema = vol.Schema(
                {
                    vol.Required(
                        CONF_BASE_URL,
                        default=str(self._current(CONF_BASE_URL, "") or ""),
                    ): TextSelector(TextSelectorConfig(type=TextSelectorType.URL)),
                    vol.Optional(
                        CONF_VEHICLES_ENDPOINT,
                        default=str(self._current(CONF_VEHICLES_ENDPOINT, "") or ""),
                    ): TextSelector(),
                    vol.Optional(
                        CONF_HTTP_METHOD,
                        default=str(
                            self._current(CONF_HTTP_METHOD, DEFAULT_HTTP_METHOD)
                        ),
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=HTTP_METHODS, mode=SelectSelectorMode.DROPDOWN
                        )
                    ),
                    vol.Optional(
                        CONF_AUTH_MODE,
                        default=str(self._current(CONF_AUTH_MODE, AUTH_NONE)),
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=AUTH_MODES,
                            mode=SelectSelectorMode.DROPDOWN,
                            translation_key="auth_mode",
                        )
                    ),
                    vol.Optional(
                        CONF_TOKEN,
                        default=str(self._current(CONF_TOKEN, "") or ""),
                    ): _password_selector(),
                    vol.Optional(
                        CONF_REFRESH_TOKEN,
                        default=str(self._current(CONF_REFRESH_TOKEN, "") or ""),
                    ): _password_selector(),
                    vol.Optional(
                        CONF_TOKEN_URL,
                        default=str(self._current(CONF_TOKEN_URL, "") or ""),
                    ): TextSelector(TextSelectorConfig(type=TextSelectorType.URL)),
                    vol.Optional(
                        CONF_CLIENT_ID,
                        default=str(self._current(CONF_CLIENT_ID, "") or ""),
                    ): TextSelector(),
                    vol.Optional(
                        CONF_CLIENT_SECRET,
                        default=str(self._current(CONF_CLIENT_SECRET, "") or ""),
                    ): _password_selector(),
                    vol.Optional(
                        CONF_ENDPOINT_PROFILE_PATH,
                        default=str(
                            self._current(CONF_ENDPOINT_PROFILE_PATH, "") or ""
                        ),
                    ): TextSelector(),
                    vol.Optional(
                        CONF_ENDPOINT_PROFILE,
                        default=str(self._current(CONF_ENDPOINT_PROFILE, "") or ""),
                    ): _multiline_text_selector(),
                    vol.Optional(
                        CONF_HEADERS,
                        default=str(self._current(CONF_HEADERS, "") or ""),
                    ): _multiline_text_selector(),
                    vol.Optional(
                        CONF_SCAN_INTERVAL,
                        default=int(
                            self._current(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
                        ),
                    ): _scan_interval_selector(),
                    vol.Optional(
                        CONF_VERIFY_SSL,
                        default=bool(
                            self._current(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
                        ),
                    ): BooleanSelector(),
                    vol.Optional(
                        CONF_REDACT_COORDINATES,
                        default=bool(
                            self._current(
                                CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES
                            )
                        ),
                    ): BooleanSelector(),
                }
            )

        return self.async_show_form(
            step_id="init", data_schema=schema, errors=errors
        )
