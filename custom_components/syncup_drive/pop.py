"""T-Life PoP (proof-of-possession) request signing for the SyncUP API.

Reverse-engineered from T-Life (``com.tmobile.tuesdays`` 12.6.1). The live API
(``t-life.t-mobile.com`` under ``syncup/v3/auth/*``) requires, on every request:

* the 1-hour ``cnf``-bound id_token in the ``authorization`` header (duplicated in
  ``x-auth-originator``), plus an ``x-subscription-key`` gateway key, and
* a short-lived **per-request** PoP JWT in the ``x-authorization`` header, signed
  with the RSA device key whose public half is bound into the token's ``cnf``
  claim.

Device-key **registration / self-provisioning** (minting the ``cnf``-bound DAT with
a locally generated key, where ``Device_PK`` is a Diffie-Hellman public value — not
this RSA key) lives in :mod:`.tlife_dat`; the ``ras/v3/token`` id_token mint lives
in :mod:`.tlife_auth`. This module is only the per-request API PoP signer.

The PoP JWT uses header ``{"typ": "JWT", "alg": "RS256", "hash": "Base64"}`` and
claims ``iat``, ``exp``, ``ehts``, ``edts`` where::

    ehts = ";".join(ordered field names that are signed)
    edts = base64url( sha256( "".join(value(f) for f in ehts_fields) ) )

The synthetic trailer depends on the request: a **GET** ends ``…;http-method;uri``
(request path incl. query string), while a **POST** ends ``…;http-method;body`` —
the captured ``fetch/dashboard``/``profile`` POSTs sign the body, **not** the uri,
and the ``thingsById`` GET signs the uri, not a body. All other entries are request
header names; their values must be byte-identical to what is sent on the wire. This
construction was validated by recomputing ``edts`` from captured POST and GET
requests and matching the value inside each real signed token exactly.

Only the signing/registration primitives live here; wiring into the request path
is done by :mod:`.auth`. ``cryptography`` and ``PyJWT`` are runtime requirements
(both are bundled with Home Assistant).
"""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Any

try:  # pragma: no cover - exercised indirectly; import guard mirrors api/auth
    import jwt as _pyjwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:  # pragma: no cover
    _pyjwt = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    rsa = None  # type: ignore[assignment]

# Default ``ehts`` field order as observed in T-Life 12.6.1 SyncUP data requests
# (``fetch/dashboard`` POST and ``fetch/thingsById`` GET share this header set). The
# synthetic trailer is NOT part of this tuple: :meth:`PopSigner.sign` appends
# ``http-method;body`` for a request with a body (POST) or ``http-method;uri`` for one
# without (GET), matching the capture. Callers may pass a different order for other
# endpoints (e.g. ``profile/v2/fetch/profile``); the trailer rule still applies.
DEFAULT_EHTS_FIELDS: tuple[str, ...] = (
    "Syncup-Product",
    "service-transaction-id",
    "activity-id",
    "Accept-Language",
    "app-version",
    "build-number",
    "device-oem",
    "device-model",
    "device-os",
    "device-os-version",
    "os-language",
    "timezone",
    "timestamp",
    "channel-id",
    "origin-application-id",
    "application-id",
    "app-name",
    "x-kyobi-participantkey",
    "interaction-id",
    "x-kyobi-appmode",
    "x-kyobi-deviceid",
    "X-Annotations",
    "x-api-call",
    "syncup_trace_id",
    "engagement-type",
    "authorization",
    "x-auth-originator",
    "session-id",
    "token-type-loa",
)

# PoP tokens observed on the wire carry a ~125 second validity window.
DEFAULT_POP_TTL_SECONDS: int = 120

# Fields the signer manages itself (never part of a caller's header-name list).
_SYNTHETIC_FIELDS = ("http-method", "uri", "body")


class PopSigningError(Exception):
    """Raised when PoP signing or key handling fails."""


def _require_crypto() -> None:
    if _pyjwt is None or serialization is None or rsa is None:
        raise PopSigningError(
            "PoP signing requires the 'cryptography' and 'PyJWT' packages"
        )


def b64url(data: bytes) -> str:
    """Return unpadded base64url text for ``data``."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_edts(ehts_fields: list[str], values: dict[str, str]) -> str:
    """Compute the ``edts`` claim.

    ``values`` maps each field name (case-insensitively) to the exact string sent
    for it. Missing fields contribute an empty string, matching the app's behaviour
    for headers that are present-but-empty. The digest is over the concatenation of
    the values in ``ehts_fields`` order, with no separator.
    """
    lut = {k.lower(): v for k, v in values.items()}
    joined = "".join(lut.get(field.lower(), "") for field in ehts_fields)
    return b64url(hashlib.sha256(joined.encode("utf-8")).digest())


def generate_device_key(key_size: int = 2048) -> Any:
    """Generate a fresh RSA private key for device registration / PoP signing."""
    _require_crypto()
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def load_private_key(pem: str | bytes) -> Any:
    """Load an RSA private key from PEM bytes/text."""
    _require_crypto()
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except Exception as err:
        raise PopSigningError(f"Could not load RSA private key: {err}") from err


def private_key_to_pem(private_key: Any) -> str:
    """Serialise ``private_key`` to unencrypted PKCS#8 PEM text."""
    _require_crypto()
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


class PopSigner:
    """Mint T-Life ``x-authorization`` PoP tokens with a device RSA key."""

    def __init__(self, private_key: Any) -> None:
        """Wrap an already-loaded ``cryptography`` RSA private key."""
        _require_crypto()
        self._key = private_key

    @classmethod
    def from_pem(cls, pem: str | bytes) -> PopSigner:
        """Construct from PEM private-key material."""
        return cls(load_private_key(pem))

    @classmethod
    def generate(cls) -> PopSigner:
        """Construct with a freshly generated device key."""
        return cls(generate_device_key())

    def public_pem(self) -> str:
        """Return the RSA PoP public key as PEM (``SubjectPublicKeyInfo``).

        This is the key whose public half is embedded during DAT self-provisioning
        and echoed back in the DAT's ``cnf`` claim (see :mod:`.tlife_dat`).
        """
        _require_crypto()
        return self._key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    def private_pem(self) -> str:
        """Export the private key as PEM (for persisting in HA storage)."""
        return private_key_to_pem(self._key)

    def sign(
        self,
        method: str,
        uri: str,
        headers: dict[str, str],
        *,
        body: str = "",
        ehts_fields: list[str] | None = None,
        ttl: int = DEFAULT_POP_TTL_SECONDS,
        now: int | None = None,
    ) -> str:
        """Return the PoP JWT for a request.

        ``headers`` supplies the values for every non-synthetic ``ehts`` field; it
        must contain exactly the headers that will be sent (empty strings allowed).
        ``uri`` is the request path including any query string; ``method`` is the
        HTTP verb (upper-cased here). ``ehts_fields`` is the header-name list WITHOUT
        the synthetic trailer; this method appends it per the captured rule — a
        request with a ``body`` (POST/PUT) signs ``http-method;body`` (no uri), one
        without (GET) signs ``http-method;uri`` (no body). A caller that already placed
        ``http-method``/``uri``/``body`` in ``ehts_fields`` is honoured verbatim.
        """
        provided = list(ehts_fields) if ehts_fields is not None else list(DEFAULT_EHTS_FIELDS)
        if any(f in _SYNTHETIC_FIELDS for f in provided):
            # Caller supplied the full ehts including its own trailer: trust it.
            fields = provided
        else:
            trailer = ["http-method", "body"] if body else ["http-method", "uri"]
            fields = provided + trailer

        values: dict[str, str] = {k: v for k, v in headers.items()}
        values["http-method"] = method.upper()
        values["uri"] = uri
        values["body"] = body

        issued = int(now if now is not None else time.time())
        claims = {
            "edts": compute_edts(fields, values),
            "ehts": ";".join(fields),
            "iat": issued,
            "exp": issued + int(ttl),
        }
        return _pyjwt.encode(
            claims,
            self._key,
            algorithm="RS256",
            headers={"typ": "JWT", "hash": "Base64"},
        )
