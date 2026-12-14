"""Password hashing and JWT helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt


BCRYPT_ROUNDS = 12
MAX_PASSWORD_BYTES = 72


class TokenError(Exception):
    """Raised when a token is missing, malformed, or expired."""


def hash_password(password: str) -> str:
    """Hash a password with bcrypt (cost 12)."""

    encoded = password.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("Password must be at most 72 bytes")
    if not encoded:
        raise ValueError("Password must not be empty")
    return bcrypt.hashpw(encoded, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode(
        "utf-8"
    )


def verify_password(password: str, password_hash: str) -> bool:
    """Return True when the password matches the stored bcrypt hash."""

    encoded = password.encode("utf-8")
    if not encoded or len(encoded) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(encoded, password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def create_access_token(
    subject: str,
    role: str,
    *,
    secret: str,
    algorithm: str = "HS256",
    expires_minutes: int = 480,
    now: datetime | None = None,
) -> tuple[str, int]:
    """Create a signed access token and return (token, expires_in_seconds)."""

    if not secret:
        raise TokenError("JWT secret is not configured")

    issued_at = now or datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=expires_minutes)
    payload = {
        "sub": subject,
        "role": role,
        "iat": int(issued_at.timestamp()),
        "exp": int((issued_at + expires_delta).timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm=algorithm)
    if isinstance(token, bytes):  # pragma: no cover - PyJWT < 2 behaviour
        token = token.decode("utf-8")
    return token, int(expires_delta.total_seconds())


def decode_token(
    token: str,
    *,
    secret: str,
    algorithm: str = "HS256",
) -> dict[str, Any]:
    """Decode and validate a token, raising TokenError on any failure."""

    if not secret:
        raise TokenError("JWT secret is not configured")
    try:
        payload = jwt.decode(token, secret, algorithms=[algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("Session expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("Invalid session token") from exc

    if not payload.get("sub"):
        raise TokenError("Invalid session token")
    return payload
