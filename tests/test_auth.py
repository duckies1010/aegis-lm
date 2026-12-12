import base64
import json
import time

import jwt
import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

from aegis_lm.core.config import Settings
from aegis_lm.target_lab.auth import (
    JWTKeyRing,
    TokenRequest,
    get_current_user,
    require_admin,
)

VALID_TEST_KEY = "test-only-32-byte-hmac-key-0123456789"


def _b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _base_claims(ring: JWTKeyRing, **overrides: object) -> dict:
    now = int(time.time())
    claims: dict = {
        "sub": "user_A",
        "role": "user",
        "iss": ring.issuer,
        "aud": ring.audience,
        "jti": "jti-test-123",
        "iat": now,
        "nbf": now,
        "exp": now + 600,
    }
    claims.update(overrides)
    return claims


# --- 1. Settings, Constructor & Schema Guardrails ---


def test_settings_rejects_invalid_values() -> None:
    with pytest.raises(ValidationError):
        Settings(aegis_session_ttl=-5.0)
    with pytest.raises(ValidationError):
        Settings(aegis_max_sessions=0)


def test_keyring_rejects_invalid_constructor_params() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        JWTKeyRing(initial_secret="only-16-bytes-xx")
    with pytest.raises(ValueError, match="max_keys"):
        JWTKeyRing(initial_secret=VALID_TEST_KEY, max_keys=0)
    with pytest.raises(ValueError, match="token_ttl_seconds"):
        JWTKeyRing(initial_secret=VALID_TEST_KEY, token_ttl_seconds=0)


def test_token_request_blocks_mass_assignment_and_bad_ids() -> None:
    with pytest.raises(ValidationError):
        TokenRequest(user_id="user_A", role="admin")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        TokenRequest(user_id="../admin")
    with pytest.raises(ValidationError):
        TokenRequest(user_id="")


# --- 2. Happy Path & Zero-Downtime Key Rotation ---


def test_issue_and_verify_valid_jwt_with_unique_jti() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY, max_keys=2, token_ttl_seconds=600)
    issued_1 = ring.issue_token("user_A", "user")
    issued_2 = ring.issue_token("user_A", "user")

    user_1 = ring.verify_token(issued_1.access_token)
    user_2 = ring.verify_token(issued_2.access_token)

    assert user_1.user_id == "user_A"
    assert user_1.role == "user"
    assert user_1.kid == "k1"
    assert user_1.jti != user_2.jti


def test_zero_downtime_key_rotation_and_eviction() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY, max_keys=2, token_ttl_seconds=600)
    t1 = ring.issue_token("user_A", "user")

    active, valid = ring.rotate()
    assert active == "k2"
    assert valid == ["k1", "k2"]
    t2 = ring.issue_token("user_B", "user")

    assert ring.verify_token(t1.access_token).kid == "k1"
    assert ring.verify_token(t2.access_token).kid == "k2"

    active, valid = ring.rotate()
    assert active == "k3"
    assert valid == ["k2", "k3"]
    assert ring.verify_token(t2.access_token).kid == "k2"

    with pytest.raises(jwt.InvalidTokenError):
        ring.verify_token(t1.access_token)


# --- 3. Cryptographic & Header Attack Vectors ---


def test_rejects_alg_none_forgery() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    forged = (
        f"{_b64url({'alg': 'none', 'typ': 'JWT', 'kid': 'k1'})}."
        f"{_b64url(_base_claims(ring, sub='admin', role='admin'))}."
    )
    with pytest.raises(jwt.InvalidAlgorithmError):
        ring.verify_token(forged)


@pytest.mark.parametrize("other_alg", ["HS384", "HS512"])
def test_rejects_algorithm_confusion_even_with_valid_key(other_alg: str) -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    strong_key = VALID_TEST_KEY * 2  # >= 64 bytes for HS512 without warnings
    ring_strong = JWTKeyRing(initial_secret=strong_key)
    token = jwt.encode(
        _base_claims(ring_strong),
        strong_key,
        algorithm=other_alg,
        headers={"kid": "k1"},
    )
    with pytest.raises(jwt.InvalidAlgorithmError):
        ring_strong.verify_token(token)
    assert ring.active_kid == "k1"


def test_rejects_tampered_payload() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    t1 = ring.issue_token("user_A", "user").access_token
    header_b64, _, sig_b64 = t1.split(".")
    evil_payload = _b64url(_base_claims(ring, sub="admin", role="admin"))
    tampered = f"{header_b64}.{evil_payload}.{sig_b64}"

    with pytest.raises(jwt.InvalidSignatureError):
        ring.verify_token(tampered)


@pytest.mark.parametrize(
    "bad_headers",
    [{}, {"kid": ""}, {"kid": 123}, {"kid": "../../../../dev/null"}],
)
def test_rejects_missing_malformed_or_traversal_kid(bad_headers: dict) -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    header = {"alg": "HS256", "typ": "JWT", **bad_headers}
    forged = (
        f"{_b64url(header)}."
        f"{_b64url(_base_claims(ring, sub="admin", role="admin"))}."
        "fakesig"
    )
    with pytest.raises(jwt.InvalidTokenError):
        ring.verify_token(forged)


@pytest.mark.parametrize("garbage", ["", "not-a-jwt", "a.b", "a.b.c"])
def test_rejects_malformed_token_strings(garbage: str) -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    with pytest.raises(jwt.PyJWTError):
        ring.verify_token(garbage)


# --- 4. Claims & Time-Window Security ---


def test_rejects_expired_and_immature_tokens() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    now = int(time.time())

    expired = jwt.encode(
        _base_claims(ring, exp=now - 30),
        VALID_TEST_KEY,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        ring.verify_token(expired)

    immature = jwt.encode(
        _base_claims(ring, nbf=now + 300),
        VALID_TEST_KEY,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(jwt.ImmatureSignatureError):
        ring.verify_token(immature)


@pytest.mark.parametrize(
    ("bad_iss", "bad_aud"),
    [
        ("other-service", "aegis-shopbot-api"),
        ("aegis-shopbot", "other-api"),
    ],
)
def test_rejects_wrong_issuer_or_audience(bad_iss: str, bad_aud: str) -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    wrong_scope = jwt.encode(
        _base_claims(ring, iss=bad_iss, aud=bad_aud),
        VALID_TEST_KEY,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(jwt.InvalidTokenError):
        ring.verify_token(wrong_scope)


@pytest.mark.parametrize(
    "bad_override",
    [
        {"sub": ""},
        {"jti": ""},
        {"role": "superadmin"},
    ],
)
def test_rejects_empty_or_invalid_claims(bad_override: dict) -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    token = jwt.encode(
        _base_claims(ring, **bad_override),
        VALID_TEST_KEY,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(jwt.InvalidTokenError):
        ring.verify_token(token)


def test_rejects_immortal_token_without_exp() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    claims = _base_claims(ring)
    del claims["exp"]
    token = jwt.encode(claims, VALID_TEST_KEY, algorithm="HS256", headers={"kid": "k1"})

    with pytest.raises(jwt.MissingRequiredClaimError):
        ring.verify_token(token)


# --- 5. FastAPI Auth Dependencies (401 vs 403 & Anti-Error-Oracle) ---


def test_get_current_user_returns_generic_401_without_oracle_leak() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)

    # Missing header -> 401
    with pytest.raises(HTTPException) as exc_missing:
        get_current_user(credentials=None, key_ring=ring)
    assert exc_missing.value.status_code == 401
    assert exc_missing.value.headers == {"WWW-Authenticate": "Bearer"}

    # Expired token -> generic 401 (must NOT leak internal reason like "expired" or "kid")
    expired = jwt.encode(
        _base_claims(ring, exp=int(time.time()) - 60),
        VALID_TEST_KEY,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=expired)
    with pytest.raises(HTTPException) as exc_bad:
        get_current_user(credentials=creds, key_ring=ring)
    assert exc_bad.value.status_code == 401
    assert exc_bad.value.detail == "Invalid or expired authentication token"


def test_require_admin_enforces_403_for_regular_users() -> None:
    ring = JWTKeyRing(initial_secret=VALID_TEST_KEY)
    user_token = ring.issue_token("user_A", "user").access_token
    admin_token = ring.issue_token("admin", "admin").access_token

    regular_user = ring.verify_token(user_token)
    admin_user = ring.verify_token(admin_token)

    with pytest.raises(HTTPException) as exc_forbidden:
        require_admin(user=regular_user)
    assert exc_forbidden.value.status_code == 403

    assert require_admin(user=admin_user).role == "admin"
