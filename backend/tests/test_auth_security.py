"""Password hashing and JWT helper tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.modules.auth.security import (
    MAX_PASSWORD_BYTES,
    TokenError,
    create_access_token,
    decode_token,
    hash_password,
    verify_password,
)


SECRET = "unit-test-secret-key-with-enough-entropy"


def test_bcrypt_round_trip() -> None:
    hashed = hash_password("correct-horse")
    assert hashed.startswith("$2")
    assert verify_password("correct-horse", hashed) is True
    assert verify_password("wrong-horse", hashed) is False


def test_bcrypt_rejects_long_passwords() -> None:
    with pytest.raises(ValueError):
        hash_password("a" * (MAX_PASSWORD_BYTES + 1))
    assert verify_password("a" * (MAX_PASSWORD_BYTES + 1), "$2b$12$" + "x" * 53) is False


def test_bcrypt_rejects_empty_password() -> None:
    with pytest.raises(ValueError):
        hash_password("")


def test_token_round_trip_carries_role() -> None:
    token, expires_in = create_access_token(
        subject="user-1",
        role="admin",
        secret=SECRET,
        expires_minutes=60,
    )
    payload = decode_token(token, secret=SECRET)

    assert expires_in == 3600
    assert payload["sub"] == "user-1"
    assert payload["role"] == "admin"
    assert payload["exp"] > payload["iat"]


def test_expired_token_is_rejected() -> None:
    issued = datetime.now(timezone.utc) - timedelta(hours=2)
    token, _ = create_access_token(
        subject="user-1",
        role="soc_analyst",
        secret=SECRET,
        expires_minutes=30,
        now=issued,
    )
    with pytest.raises(TokenError):
        decode_token(token, secret=SECRET)


def test_tampered_token_is_rejected() -> None:
    token, _ = create_access_token(
        subject="user-1", role="admin", secret=SECRET
    )
    tampered = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    with pytest.raises(TokenError):
        decode_token(tampered, secret=SECRET)


def test_missing_secret_is_rejected() -> None:
    with pytest.raises(TokenError):
        create_access_token("user-1", "admin", secret="")
