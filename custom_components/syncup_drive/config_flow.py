"""Self-guided config + options flow for the T-Mobile SyncUP DRIVE integration.

Setup is a single, automatic flow: the user supplies their T-Mobile ID credentials,
the integration generates its own device keys, self-provisions an 8-day DAT
(``cnf``-bound to that key), logs in via ``ras/v3/token``, and — only when the server
demands it — guides the user through MFA, then mints the 1-hour API id_token. After
that, all renewals are headless. No base URL, endpoint profile, auth-mode choice, or
manual token is ever requested.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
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
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import (
    AUTH_TLIFE_POP,
    AUTH_TLIFE_RELAY,
    CONF_AUTH_MODE,
    CONF_BASE_URL,
    CONF_DAT,
    CONF_DAT_DEVICE_ID,
    CONF_DEVICE_AUTH_PRIVATE_KEY,
    CONF_DH_PRIVATE_KEY,
    CONF_MODE,
    CONF_NAME,
    CONF_ORIGINATOR_TOKEN,
    CONF_POP_PRIVATE_KEY,
    CONF_REDACT_COORDINATES,
    CONF_RELAY_AUTH_TOKEN,
    CONF_RELAY_STRATEGY,
    CONF_RELAY_URL,
    CONF_SCAN_INTERVAL,
    CONF_SESSION_ID,
    CONF_SSO_SESSION_ID,
    CONF_TOKEN,
    CONF_USER_ID,
    CONF_VERIFY_SSL,
    DEFAULT_NAME,
    DEFAULT_REDACT_COORDINATES,
    DEFAULT_RELAY_STRATEGY,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
    MODE_TLIFE_API,
    RELAY_STRATEGIES,
    TLIFE_BASE_URL,
    TLIFE_DAT_BASE_URL,
)
from .pop import generate_device_key, load_private_key, private_key_to_pem
from .relay_client import async_relay_reachable
from .tlife_auth import (
    RasLoginError,
    async_mint_id_token,
    async_nas_app_auth,
    async_ras_login,
)
from .tlife_dat import DatProvisionError, DeviceKeyMaterial, self_provision_dat

_LOGGER = logging.getLogger(__name__)

# Form-only field keys (never persisted).
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_REDIRECT_URL = "redirect_url"
CONF_CAPTURED_SESSION = "captured_session"


def _strategy_selector() -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(
            options=list(RELAY_STRATEGIES),
            mode=SelectSelectorMode.DROPDOWN,
            translation_key="relay_strategy",
        )
    )


def _encode_signin_url(url: str) -> str:
    """Make the T-Mobile sign-in URL safe to paste into a browser address bar.

    T-Mobile returns the authorize URL with *literal spaces* in the ``scope`` value
    (``scope=TMO_ID_profile extended_lines …``); a browser truncates or mis-handles
    that. Percent-encode the spaces (and any other whitespace) without touching the
    rest of the URL, which the server already returned in the form it expects.
    """
    return (url or "").replace(" ", "%20").replace("\t", "%09")


def _extract_session_from_redirect(pasted: str) -> tuple[str, str] | None:
    """Pull ``(sso_session_id, user_id)`` out of the browser-login redirect.

    After the user signs in, T-Mobile redirects to
    ``https://localhost?access_token=<URL-encoded JSON>&state=...``. That JSON holds a
    verified ``sso_session_id`` and ``user_id`` (prefixed ``uid:``). Accepts the full
    redirect URL, just its query string, or the decoded ``access_token`` JSON object.
    """
    text = (pasted or "").strip()
    if not text:
        return None
    obj: Any = None
    try:
        if "access_token=" in text:
            query = text.split("?", 1)[1] if "?" in text else text
            params = urllib.parse.parse_qs(query)
            raw = params.get("access_token", [None])[0]
            if raw is not None:
                obj = json.loads(raw)
        elif text.startswith("{"):
            obj = json.loads(text)
    except (ValueError, IndexError):
        return None
    if not isinstance(obj, dict):
        return None
    sso = obj.get("sso_session_id")
    user_id = str(obj.get("user_id") or "")
    if user_id.startswith("uid:"):
        user_id = user_id[4:]
    if not isinstance(sso, str) or not sso or not user_id:
        return None
    return sso, user_id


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
        """Set up from a captured session (preferred) or a T-Mobile ID password login.

        The reliable path is to paste a verified session captured from a real T-Life
        sign-in (the ``access_token`` JSON from the ``…?access_token=`` redirect, or the
        ``sso_session_id``/``user_id``): HA self-provisions its own DAT and mints against
        that session — no HA-side password or browser round-trip needed. A username +
        password is still accepted (HA does the ``ras/v3/code`` login, then the MFA step).
        """
        errors: dict[str, str] = {}

        if user_input is not None:
            username = (user_input.get(CONF_USERNAME) or "").strip()
            password = user_input.get(CONF_PASSWORD) or ""
            captured = (user_input.get(CONF_CAPTURED_SESSION) or "").strip()
            relay_url = (user_input.get(CONF_RELAY_URL) or "").strip()
            scan_interval = int(
                user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
            )
            name = (user_input.get(CONF_NAME) or DEFAULT_NAME).strip()

            if relay_url:
                self._pending = {
                    CONF_NAME: name,
                    CONF_SCAN_INTERVAL: scan_interval,
                }
                return await self._async_setup_relay(
                    relay_url,
                    strategy=(
                        user_input.get(CONF_RELAY_STRATEGY) or DEFAULT_RELAY_STRATEGY
                    ),
                    auth_token=(user_input.get(CONF_RELAY_AUTH_TOKEN) or "").strip(),
                    errors=errors,
                )
            if captured:
                self._pending = {
                    CONF_NAME: name,
                    CONF_SCAN_INTERVAL: scan_interval,
                    CONF_USERNAME: username,
                }
                return await self._async_seed_from_session(captured, errors)
            if username and password:
                await self.async_set_unique_id(username.lower())
                self._abort_if_unique_id_configured()
                self._pending = {
                    CONF_NAME: name,
                    CONF_SCAN_INTERVAL: scan_interval,
                    CONF_USERNAME: username,
                }
                return await self._async_login(username, password, errors)
            errors["base"] = "missing_credentials"

        return self.async_show_form(
            step_id="user", data_schema=self._user_schema(), errors=errors
        )

    def _user_schema(self) -> vol.Schema:
        """Entry schema: a captured session, username + password, or an app-host relay."""
        return vol.Schema(
            {
                vol.Optional(CONF_CAPTURED_SESSION, default=""): TextSelector(),
                vol.Optional(CONF_USERNAME, default=""): TextSelector(),
                vol.Optional(CONF_PASSWORD, default=""): _password_selector(),
                vol.Optional(CONF_RELAY_URL, default=""): TextSelector(),
                vol.Optional(
                    CONF_RELAY_STRATEGY, default=DEFAULT_RELAY_STRATEGY
                ): _strategy_selector(),
                vol.Optional(CONF_RELAY_AUTH_TOKEN, default=""): _password_selector(),
                vol.Optional(CONF_NAME, default=DEFAULT_NAME): TextSelector(),
                vol.Optional(
                    CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                ): _scan_interval_selector(),
            }
        )

    async def _async_setup_relay(
        self,
        relay_url: str,
        *,
        strategy: str,
        auth_token: str,
        errors: dict[str, str],
    ) -> ConfigFlowResult:
        """Create an app-host relay entry after confirming the relay is reachable.

        No T-Mobile login happens here: the real T-Life app on the donor phone mints the
        tokens and the relay serves them. HA only generates its own device key (used to
        sign the per-request PoP in the ``token`` strategy; harmless for ``data``).
        """
        from .api import SyncUpDriveAuthError, SyncUpDriveConnectionError

        await self.async_set_unique_id(f"relay:{relay_url.lower()}")
        self._abort_if_unique_id_configured()

        session = async_get_clientsession(self.hass)
        try:
            reachable = await async_relay_reachable(
                session, relay_url, auth_token=auth_token or None
            )
        except SyncUpDriveAuthError as err:
            _LOGGER.warning("SyncUP DRIVE relay rejected the shared secret: %s", err)
            errors["base"] = "relay_auth"
            return self._reshow(errors)
        except SyncUpDriveConnectionError as err:
            _LOGGER.warning("SyncUP DRIVE relay was unreachable: %s", err)
            errors["base"] = "relay_unreachable"
            return self._reshow(errors)
        if not reachable:
            errors["base"] = "relay_unreachable"
            return self._reshow(errors)

        rsa_pem, _dh_pem = self._load_or_generate_keys().to_pems()
        if strategy not in RELAY_STRATEGIES:
            strategy = DEFAULT_RELAY_STRATEGY
        data = {
            CONF_MODE: MODE_TLIFE_API,
            CONF_NAME: self._pending.get(CONF_NAME, DEFAULT_NAME),
            CONF_AUTH_MODE: AUTH_TLIFE_RELAY,
            CONF_BASE_URL: TLIFE_BASE_URL,
            CONF_VERIFY_SSL: True,
            CONF_REDACT_COORDINATES: DEFAULT_REDACT_COORDINATES,
            CONF_SCAN_INTERVAL: self._pending.get(
                CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
            ),
            CONF_RELAY_URL: relay_url,
            CONF_RELAY_STRATEGY: strategy,
            CONF_RELAY_AUTH_TOKEN: auth_token,
            CONF_POP_PRIVATE_KEY: rsa_pem,
        }
        return self.async_create_entry(title=data[CONF_NAME], data=data)

    async def _async_seed_from_session(
        self, captured: str, errors: dict[str, str]
    ) -> ConfigFlowResult:
        """Provision HA's own DAT and mint directly from a pasted captured session."""
        extracted = _extract_session_from_redirect(captured)
        if extracted is None:
            errors["base"] = "invalid_redirect"
            return self._reshow(errors)
        sso_session_id, user_id = extracted

        await self.async_set_unique_id(
            (self._pending.get(CONF_USERNAME) or user_id).lower()
        )
        self._abort_if_unique_id_configured()

        session = async_get_clientsession(self.hass)
        key_material = self._load_or_generate_keys()
        rsa_pem, dh_pem = key_material.to_pems()
        try:
            prov = await self_provision_dat(session, TLIFE_DAT_BASE_URL, key_material)
            minted = await async_mint_id_token(
                session,
                TLIFE_DAT_BASE_URL,
                dat=prov.dat,
                device_id_b64=prov.device_id_b64,
                user_id=user_id,
                sso_session_id=sso_session_id,
                rsa_private_key=key_material.rsa_private,
            )
            # Upgrade to the swk-attested token the SyncUP data API requires.
            swk_token = await async_nas_app_auth(
                session,
                TLIFE_DAT_BASE_URL,
                dat=prov.dat,
                device_id_b64=prov.device_id_b64,
                rsa_private_key=key_material.rsa_private,
                device_auth_private_key=load_private_key(self._device_auth_pem()),
                user_id=minted.user_id or user_id,
                msisdn=minted.msisdn or "",
                ban=minted.ban or "",
                session_jwt=minted.session_jwt or "",
            )
        except DatProvisionError as err:
            _LOGGER.warning("SyncUP DRIVE device-key self-provisioning failed: %s", err)
            errors["base"] = "cannot_connect"
            return self._reshow(errors)
        except (RuntimeError, ValueError) as err:
            _LOGGER.warning("SyncUP DRIVE mint from captured session failed: %s", err)
            errors["base"] = "mfa_incomplete"
            return self._reshow(errors)

        self._pending.update(
            {
                CONF_POP_PRIVATE_KEY: rsa_pem,
                CONF_DH_PRIVATE_KEY: dh_pem,
                CONF_DAT: prov.dat,
                CONF_DAT_DEVICE_ID: prov.device_id_b64,
                CONF_USER_ID: user_id,
                CONF_SESSION_ID: minted.session_number or "",
            }
        )
        return self._async_finalize(swk_token, minted.sso_session_id)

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
            self._pending["verify_url"] = _encode_signin_url(result.web_view_url or "")
            return await self.async_step_mfa()

        errors["base"] = "invalid_auth"
        return self._reshow(errors)

    def _reshow(self, errors: dict[str, str]) -> ConfigFlowResult:
        """Re-show whichever entry step we are on (user or reauth) with errors."""
        step = "reauth_confirm" if self._reauth_entry is not None else "user"
        schema = self._reauth_schema() if step == "reauth_confirm" else self._user_schema()
        return self.async_show_form(step_id=step, data_schema=schema, errors=errors)

    # --- step 2: browser-assisted verification -----------------------------------

    async def async_step_mfa(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Finish sign-in in a browser, then mint HA's token from the pasted result.

        T-Mobile's verification (SMS code, push, biometric, Akamai bot-check) can't be
        driven from Home Assistant, so the user completes it in a normal browser. That
        browser lands on ``https://localhost?access_token=…`` (which won't load — the
        URL is just read from the address bar) carrying a verified ``sso_session_id``.
        We exchange that session with HA's own self-provisioned DAT, so the resulting
        id_token is bound to HA's key.
        """
        errors: dict[str, str] = {}

        if user_input is not None:
            extracted = _extract_session_from_redirect(
                user_input.get(CONF_REDIRECT_URL, "")
            )
            if extracted is None:
                errors["base"] = "invalid_redirect"
            else:
                sso_session_id, user_id = extracted
                session = async_get_clientsession(self.hass)
                try:
                    rsa_private = DeviceKeyMaterial.from_pems(
                        self._pending[CONF_POP_PRIVATE_KEY],
                        self._pending[CONF_DH_PRIVATE_KEY],
                    ).rsa_private
                    minted = await async_mint_id_token(
                        session,
                        TLIFE_DAT_BASE_URL,
                        dat=self._pending[CONF_DAT],
                        device_id_b64=self._pending[CONF_DAT_DEVICE_ID],
                        user_id=user_id,
                        sso_session_id=sso_session_id,
                        rsa_private_key=rsa_private,
                    )
                    # Upgrade to the swk-attested token the SyncUP data API requires.
                    swk_token = await async_nas_app_auth(
                        session,
                        TLIFE_DAT_BASE_URL,
                        dat=self._pending[CONF_DAT],
                        device_id_b64=self._pending[CONF_DAT_DEVICE_ID],
                        rsa_private_key=rsa_private,
                        device_auth_private_key=load_private_key(self._device_auth_pem()),
                        user_id=minted.user_id or user_id,
                        msisdn=minted.msisdn or "",
                        ban=minted.ban or "",
                        session_jwt=minted.session_jwt or "",
                    )
                except (RuntimeError, ValueError) as err:
                    _LOGGER.warning(
                        "SyncUP DRIVE token exchange after browser sign-in failed: %s", err
                    )
                    errors["base"] = "mfa_incomplete"
                else:
                    # Use the verified identity for the stored entry.
                    self._pending[CONF_USER_ID] = user_id
                    self._pending[CONF_SESSION_ID] = minted.session_number or ""
                    return self._async_finalize(swk_token, minted.sso_session_id)

        schema = vol.Schema({vol.Required(CONF_REDIRECT_URL, default=""): TextSelector()})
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
            CONF_SESSION_ID: self._pending.get(CONF_SESSION_ID, ""),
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

    def _device_auth_pem(self) -> str:
        """Reuse a stored swk device-auth key (reauth), else generate + stage a fresh one.

        This is the 2nd RSA key that PS256-signs the ``deviceAssertion`` for the
        nas/v1/app/auth swk upgrade. It is attestation material (not the PoP/``cnf``
        key), so regenerating is harmless; persisting keeps it stable across reauths.
        """
        if self._reauth_entry is not None:
            stored = self._reauth_entry.data.get(CONF_DEVICE_AUTH_PRIVATE_KEY)
            if stored:
                self._pending[CONF_DEVICE_AUTH_PRIVATE_KEY] = str(stored)
                return str(stored)
        pem = private_key_to_pem(generate_device_key())
        self._pending[CONF_DEVICE_AUTH_PRIVATE_KEY] = pem
        return pem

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
