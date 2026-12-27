"""Tests for T-Life PoP signing and DAT registration helpers (pop.py).

These are pure offline tests: they generate a throwaway RSA key and verify the
PoP construction is internally consistent and matches the reverse-engineered
formula (edts = base64url(sha256(concat of ehts values)); http-method/uri synthetic
fields last). No network and no real tokens are involved.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

jwt = pytest.importorskip("jwt")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402

from custom_components.syncup_drive.pop import (  # noqa: E402
    DEFAULT_EHTS_FIELDS,
    PopSigner,
    b64url,
    compute_edts,
)


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _decode_segment(token: str, index: int) -> dict:
    return json.loads(_b64url_decode(token.split(".")[index]))


def test_compute_edts_known_answer():
    fields = ["a", "b", "http-method", "uri"]
    values = {"a": "1", "b": "2", "http-method": "GET", "uri": "/x?y=1"}
    expected = b64url(hashlib.sha256(b"12GET/x?y=1").digest())
    assert compute_edts(fields, values) == expected


def test_compute_edts_missing_field_is_empty_string():
    assert compute_edts(["present", "absent"], {"present": "v"}) == b64url(
        hashlib.sha256(b"v").digest()
    )


def test_compute_edts_is_case_insensitive_on_field_names():
    assert compute_edts(["X-Thing"], {"x-thing": "v"}) == compute_edts(
        ["x-thing"], {"X-Thing": "v"}
    )


def test_sign_roundtrip_matches_formula_and_verifies():
    signer = PopSigner.generate()
    headers = {
        "authorization": "accesstoken",
        "x-auth-originator": "accesstoken",
        "timestamp": "1700000000000",
    }
    ehts = ["authorization", "x-auth-originator", "timestamp", "http-method", "uri"]
    uri = "/syncup/v3/auth/fetch/location-history?thingId=abc"
    token = signer.sign("get", uri, headers, ehts_fields=ehts, ttl=120, now=1700000000)

    header = _decode_segment(token, 0)
    claims = _decode_segment(token, 1)
    assert header == {"typ": "JWT", "alg": "RS256", "hash": "Base64"}
    assert claims["ehts"] == ";".join(ehts)
    assert claims["exp"] - claims["iat"] == 120

    # Recompute edts exactly as the server would (method upper-cased, full uri).
    values = {**headers, "http-method": "GET", "uri": uri}
    assert claims["edts"] == compute_edts(ehts, values)

    # RS256 signature must verify against the device public key.
    pub_pem = PopSigner.from_pem(signer.private_pem())._key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    decoded = jwt.decode(
        token, pub_pem, algorithms=["RS256"], options={"verify_exp": False}
    )
    assert decoded["edts"] == claims["edts"]


def test_sign_includes_body_for_post():
    signer = PopSigner.generate()
    ehts = ["authorization", "body", "http-method", "uri"]
    body = '{"k":"v"}'
    token = signer.sign(
        "POST", "/p", {"authorization": "AT"}, body=body, ehts_fields=ehts, now=1
    )
    claims = _decode_segment(token, 1)
    expected = compute_edts(
        ehts, {"authorization": "AT", "body": body, "http-method": "POST", "uri": "/p"}
    )
    assert claims["edts"] == expected
    # The body must actually change the digest.
    other = signer.sign(
        "POST", "/p", {"authorization": "AT"}, body="", ehts_fields=ehts, now=1
    )
    assert _decode_segment(other, 1)["edts"] != claims["edts"]


def test_sign_appends_synthetic_fields_when_missing():
    signer = PopSigner.generate()
    token = signer.sign("GET", "/p", {}, ehts_fields=["authorization"])
    ehts = _decode_segment(token, 1)["ehts"].split(";")
    assert ehts[-2:] == ["http-method", "uri"]


def test_default_ehts_fields_have_no_synthetic_trailer():
    # The synthetic trailer is appended by sign() per method/body, not baked in.
    assert DEFAULT_EHTS_FIELDS[-1] == "token-type-loa"
    assert "http-method" not in DEFAULT_EHTS_FIELDS
    assert "uri" not in DEFAULT_EHTS_FIELDS
    assert "body" not in DEFAULT_EHTS_FIELDS


def test_sign_trailer_is_body_for_post_and_uri_for_get():
    signer = PopSigner.generate()
    # POST (has a body) signs http-method;body, NOT uri (matches fetch/dashboard).
    post = _decode_segment(
        signer.sign("POST", "/d", {}, body='{"x":1}'), 1
    )["ehts"].split(";")
    assert post[-2:] == ["http-method", "body"]
    assert "uri" not in post
    # GET (no body) signs http-method;uri, NOT body (matches fetch/thingsById).
    get = _decode_segment(signer.sign("GET", "/d", {}), 1)["ehts"].split(";")
    assert get[-2:] == ["http-method", "uri"]
    assert "body" not in get


def test_pem_roundtrip_preserves_pop_public_key():
    signer = PopSigner.generate()
    pem = signer.private_pem()
    assert PopSigner.from_pem(pem).public_pem() == signer.public_pem()
    assert signer.public_pem().startswith("-----BEGIN PUBLIC KEY-----")
