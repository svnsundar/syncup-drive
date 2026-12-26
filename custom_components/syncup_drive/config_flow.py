"""Self-guided config + options flow for the T-Mobile SyncUP DRIVE integration.

Setup is a single, automatic flow: the user supplies their T-Mobile ID credentials,
the integration generates its own device keys, self-provisions an 8-day DAT
(``cnf``-bound to that key), logs in via ``ras/v3/token``, and — only when the server
demands it — guides the user through MFA, then mints the 1-hour API id_token. After
that, all renewals are headless. No base URL, endpoint profile, auth-mode choice, or
manual token is ever requested.
"""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol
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
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import (
    AUTH_TLIFE_POP,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DH_PRIVATE_KEY,
    CONF_MODE,
    CONF_NAME,
    CONF_ORIGINATOR_TOKEN,
    CONF_POP_PRIVATE_KEY,
    CONF_REDACT_COORDINATES,
    CONF_SCAN_INTERVAL,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    CONF_USER_ID,
    CONF_VERIFY_SSL,
    DEFAULT_NAME,
    DEFAULT_REDACT_COORDINATES,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
    MODE_TLIFE_API,
    TLIFE_BASE_URL,
    TLIFE_DAT_BASE_URL,
)
from .tlife_auth import (
    RasLoginError,
    async_mint_id_token,
    async_ras_login,
)
from .tlife_dat import DatProvisionError, DeviceKeyMaterial, self_provision_dat

_LOGGER = logging.getLogger(__name__)

# Form-only field keys (never persisted).
CONF_USERNAME = "username"
CONF_PASSWORD = "password"


def _password_selector() -> TextSelector:
    return TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _scan_interval_selector() -> NumberSelector:
    return NumberSelector(
        NumberSelectorConfig(
            min=MIN_SCAN_INTERVAL,
            max=MAX_SCAN_INTERVAL,
            step=5,
            unit_of_measurement="s",
            mode=NumberSelectorMode.BOX,
        )
    )


class SyncUpDriveConfigFlow(ConfigFlow, domain=DOMAIN):
    """Self-guided config flow: credentials -> auto-provision -> MFA if required."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize flow state carried across the login/MFA steps."""
        self._reauth_entry: ConfigEntry | None = None
        # Material carried from the credential step into the MFA step.
        self._pending: dict[str, Any] = {}

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> SyncUpDriveOptionsFlow:
        """Return the options flow handler."""
        return SyncUpDriveOptionsFlow()

    # --- step 1: credentials -----------------------------------------------------

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Collect T-Mobile ID credentials and start automatic provisioning."""
        errors: dict[str, str] = {}

        if user_input is not None:
            username = (user_input.get(CONF_USERNAME) or "").strip()
            password = user_input.get(CONF_PASSWORD) or ""
            scan_interval = int(
                user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
            )
            name = (user_input.get(CONF_NAME) or DEFAULT_NAME).strip()

            if not username or not password:
                errors["base"] = "missing_credentials"
            else:
                await self.async_set_unique_id(username.lower())
                self._abort_if_unique_id_configured()
                self._pending = {
                    CONF_NAME: name,
                    CONF_SCAN_INTERVAL: scan_interval,
                    CONF_USERNAME: username,
                }
                return await self._async_login(username, password, errors)

        schema = vol.Schema(
            {
                vol.Required(CONF_USERNAME, default=""): TextSelector(),
                vol.Required(CONF_PASSWORD, default=""): _password_selector(),
                vol.Optional(CONF_NAME, default=DEFAULT_NAME): TextSelector(),
                vol.Optional(
                    CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                ): _scan_interval_selector(),
            }
        )
        return self.async_show_form(
            step_id="user", data_schema=schema, errors=errors
        )

    # --- shared: provision + password login --------------------------------------

    async def _async_login(
        self, username: str, password: str, errors: dict[str, str]
    ) -> ConfigFlowResult:
        """Generate keys, self-provision the DAT, and do the password login."""
        session = async_get_clientsession(self.hass)

        # Reuse stored device keys on reauth so the cnf binding stays stable.
        key_material = self._load_or_generate_keys()
        rsa_pem, dh_pem = key_material.to_pems()

        try:
            prov = await self_provision_dat(session, TLIFE_DAT_BASE_URL, key_material)
            result = await async_ras_login(
                session,
                TLIFE_DAT_BASE_URL,
                username=username,
                password=password,
                dat=prov.dat,
                device_id_b64=prov.device_id_b64,
                rsa_private_key=key_material.rsa_private,
            )
        except RasLoginError as err:
            # Visible at the default log level, with T-Mobile's own response, so a
            # rejected sign-in can be diagnosed without enabling debug logging.
            _LOGGER.warning("SyncUP DRIVE sign-in rejected by T-Mobile: %s", err)
            errors["base"] = "invalid_auth"
            return self._reshow(errors)
        except DatProvisionError as err:
            _LOGGER.warning("SyncUP DRIVE device-key self-provisioning failed: %s", err)
            errors["base"] = "cannot_connect"
            return self._reshow(errors)
        except (TimeoutError, OSError) as err:
            _LOGGER.warning("SyncUP DRIVE network error during sign-in: %s", err)
            errors["base"] = "cannot_connect"
            return self._reshow(errors)

        # Carry what both the MFA step and finalize need.
        self._pending.update(
            {
                CONF_POP_PRIVATE_KEY: rsa_pem,
                CONF_DH_PRIVATE_KEY: dh_pem,
                CONF_DAT: prov.dat,
                CONF_DAT_DEVICE_ID: prov.device_id_b64,
                CONF_USER_ID: result.user_id or username,
                CONF_SSO_SESSION_ID: result.sso_session_id or "",
            }
        )

        if result.id_token:
            # Trusted device — no second factor required.
            return self._async_finalize(result.id_token, result.sso_session_id or "")

        if result.needs_mfa:
            self._pending["verify_url"] = result.web_view_url or ""
            return await self.async_step_mfa()

        errors["base"] = "invalid_auth"
        return self._reshow(errors)

    def _reshow(self, errors: dict[str, str]) -> ConfigFlowResult:
        """Re-show whichever entry step we are on (user or reauth) with errors."""
        step = "reauth_confirm" if self._reauth_entry is not None else "user"
        if step == "reauth_confirm":
            schema = self._reauth_schema()
        else:
            schema = vol.Schema(
                {
                    vol.Required(CONF_USERNAME, default=""): TextSelector(),
                    vol.Required(CONF_PASSWORD, default=""): _password_selector(),
                    vol.Optional(CONF_NAME, default=DEFAULT_NAME): TextSelector(),
                    vol.Optional(
                        CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                    ): _scan_interval_selector(),
                }
            )
        return self.async_show_form(step_id=step, data_schema=schema, errors=errors)

    # --- step 2: guided MFA ------------------------------------------------------

    async def async_step_mfa(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Wait for the user to complete MFA, then exchange the sso_session."""
        errors: dict[str, str] = {}

        if user_input is not None:
            session = async_get_clientsession(self.hass)
            try:
                minted = await async_mint_id_token(
                    session,
                    TLIFE_DAT_BASE_URL,
                    dat=self._pending[CONF_DAT],
                    device_id_b64=self._pending[CONF_DAT_DEVICE_ID],
                    user_id=self._pending[CONF_USER_ID],
                    sso_session_id=self._pending[CONF_SSO_SESSION_ID],
                    rsa_private_key=DeviceKeyMaterial.from_pems(
                        self._pending[CONF_POP_PRIVATE_KEY],
                        self._pending[CONF_DH_PRIVATE_KEY],
                    ).rsa_private,
                )
            except (RuntimeError, ValueError) as err:
                _LOGGER.warning("SyncUP DRIVE post-MFA token exchange failed: %s", err)
                errors["base"] = "mfa_incomplete"
            else:
                return self._async_finalize(minted.id_token, minted.sso_session_id)

        schema = vol.Schema({vol.Optional("confirm", default=True): BooleanSelector()})
        return self.async_show_form(
            step_id="mfa",
            data_schema=schema,
            errors=errors,
            description_placeholders={"verify_url": self._pending.get("verify_url", "")},
        )

    # --- finalize ----------------------------------------------------------------

    def _async_finalize(self, id_token: str, sso_session_id: str) -> ConfigFlowResult:
        """Build the entry data and create (or update, on reauth) the config entry."""
        data = {
            CONF_MODE: MODE_TLIFE_API,
            CONF_NAME: self._pending.get(CONF_NAME, DEFAULT_NAME),
            CONF_AUTH_MODE: AUTH_TLIFE_POP,
            CONF_BASE_URL: TLIFE_BASE_URL,
            CONF_VERIFY_SSL: True,
            CONF_REDACT_COORDINATES: DEFAULT_REDACT_COORDINATES,
            CONF_SCAN_INTERVAL: self._pending.get(
                CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
            ),
            CONF_USER_ID: self._pending[CONF_USER_ID],
            CONF_SSO_SESSION_ID: sso_session_id,
            CONF_TOKEN: id_token,
            CONF_ORIGINATOR_TOKEN: id_token,
            CONF_POP_PRIVATE_KEY: self._pending[CONF_POP_PRIVATE_KEY],
            CONF_DH_PRIVATE_KEY: self._pending[CONF_DH_PRIVATE_KEY],
            CONF_DAT: self._pending[CONF_DAT],
            CONF_DAT_DEVICE_ID: self._pending[CONF_DAT_DEVICE_ID],
        }

        if self._reauth_entry is not None:
            return self.async_update_reload_and_abort(
                self._reauth_entry, data=data, reason="reauth_successful"
            )

        return self.async_create_entry(title=data[CONF_NAME], data=data)

    def _load_or_generate_keys(self) -> DeviceKeyMaterial:
        """Reuse the entry's stored device keys on reauth, else generate fresh ones."""
        if self._reauth_entry is not None:
            rsa_pem = self._reauth_entry.data.get(CONF_POP_PRIVATE_KEY)
            dh_pem = self._reauth_entry.data.get(CONF_DH_PRIVATE_KEY)
            if rsa_pem and dh_pem:
                try:
                    return DeviceKeyMaterial.from_pems(rsa_pem, dh_pem)
                except DatProvisionError:
                    pass
        return DeviceKeyMaterial.generate()

    # --- reauth ------------------------------------------------------------------

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        """Begin re-authentication (the sso_session expired and can't be refreshed)."""
        self._reauth_entry = self.hass.config_entries.async_get_entry(
            self.context["entry_id"]
        )
        return await self.async_step_reauth_confirm()

    def _reauth_schema(self) -> vol.Schema:
        default_user = ""
        if self._reauth_entry is not None:
            default_user = str(self._reauth_entry.data.get(CONF_USERNAME, ""))
        return vol.Schema(
            {
                vol.Required(CONF_USERNAME, default=default_user): TextSelector(),
                vol.Required(CONF_PASSWORD, default=""): _password_selector(),
            }
        )

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Re-run the guided login for an existing entry."""
        assert self._reauth_entry is not None
        errors: dict[str, str] = {}

        if user_input is not None:
            username = (user_input.get(CONF_USERNAME) or "").strip()
            password = user_input.get(CONF_PASSWORD) or ""
            if not username or not password:
                errors["base"] = "missing_credentials"
            else:
                self._pending = {
                    CONF_NAME: self._reauth_entry.data.get(CONF_NAME, DEFAULT_NAME),
                    CONF_SCAN_INTERVAL: self._reauth_entry.data.get(
                        CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
                    ),
                    CONF_USERNAME: username,
                }
                return await self._async_login(username, password, errors)

        return self.async_show_form(
            step_id="reauth_confirm", data_schema=self._reauth_schema(), errors=errors
        )


class SyncUpDriveOptionsFlow(OptionsFlow):
    """Polling interval and privacy options for an existing entry."""

    def _current(self, key: str, default: Any = None) -> Any:
        if key in self.config_entry.options:
            return self.config_entry.options[key]
        return self.config_entry.data.get(key, default)

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show and save the two user-tunable options."""
        if user_input is not None:
            return self.async_create_entry(title="", data=dict(user_input))

        schema = vol.Schema(
            {
                vol.Optional(
                    CONF_SCAN_INTERVAL,
                    default=int(self._current(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)),
                ): _scan_interval_selector(),
                vol.Optional(
                    CONF_REDACT_COORDINATES,
                    default=bool(
                        self._current(CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES)
                    ),
                ): BooleanSelector(),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
