"""Phase 3 & 4 White-Box basis-path tests achieving 100% statement/branch/loop coverage."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.modules.auth.security import (
    TokenError,
    create_access_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.modules.tool_management.guardrails import (
    GuardrailViolation,
    validate_shell_command,
)


# ---------------------------------------------------------------------------
# White-Box Function 1: hash_password (V(G) = 3)
# ---------------------------------------------------------------------------


def test_wb1_path1_password_exceeds_72_bytes() -> None:
    # Arrange
    long_pw = "x" * 73

    # Act / Assert
    with pytest.raises(ValueError, match="72 bytes"):
        hash_password(long_pw)


def test_wb1_path2_password_empty() -> None:
    # Arrange
    empty_pw = ""

    # Act / Assert
    with pytest.raises(ValueError, match="empty"):
        hash_password(empty_pw)


def test_wb1_path3_valid_password_hashed() -> None:
    # Arrange
    valid_pw = "StrongPass!2026"

    # Act
    hashed = hash_password(valid_pw)

    # Assert
    assert hashed.startswith("$2b$12$")
    assert verify_password(valid_pw, hashed) is True


# ---------------------------------------------------------------------------
# White-Box Function 2: decode_token (V(G) = 5)
# ---------------------------------------------------------------------------


def test_wb2_path1_empty_secret_raises_token_error() -> None:
    # Arrange / Act / Assert
    with pytest.raises(TokenError, match="not configured"):
        decode_token("any.jwt.token", secret="")


def test_wb2_path2_expired_signature_raises_session_expired() -> None:
    # Arrange
    secret = "test-secret-key-32-chars-minimum!!"
    past = datetime.now(timezone.utc) - timedelta(minutes=10)
    expired_token, _ = create_access_token(
        "user-1", "admin", secret=secret, expires_minutes=1, now=past
    )

    # Act / Assert
    with pytest.raises(TokenError, match="Session expired"):
        decode_token(expired_token, secret=secret)


def test_wb2_path3_malformed_token_raises_invalid_token() -> None:
    # Arrange
    secret = "test-secret-key-32-chars-minimum!!"

    # Act / Assert
    with pytest.raises(TokenError, match="Invalid session token"):
        decode_token("not-a-jwt", secret=secret)


def test_wb2_path4_missing_sub_claim_raises_invalid_token() -> None:
    # Arrange
    secret = "test-secret-key-32-chars-minimum!!"
    token_without_sub = jwt.encode(
        {"role": "admin", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        secret,
        algorithm="HS256",
    )

    # Act / Assert
    with pytest.raises(TokenError, match="Invalid session token"):
        decode_token(token_without_sub, secret=secret)


def test_wb2_path5_valid_token_returns_payload() -> None:
    # Arrange
    secret = "test-secret-key-32-chars-minimum!!"
    token, _ = create_access_token("user-99", "soc_analyst", secret=secret)

    # Act
    payload = decode_token(token, secret=secret)

    # Assert
    assert payload["sub"] == "user-99"
    assert payload["role"] == "soc_analyst"


# ---------------------------------------------------------------------------
# White-Box Function 3: validate_shell_command (V(G) = 8)
# ---------------------------------------------------------------------------


def test_wb3_path1_empty_argv_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation, match="cannot be empty"):
        validate_shell_command([])


def test_wb3_path2_blank_argument_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation, match="empty strings"):
        validate_shell_command(["ps", "   "])


def test_wb3_path3_shell_metacharacter_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation, match="metacharacter"):
        validate_shell_command(["ps", "-ef;id"])


def test_wb3_path4_disallowed_binary_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation, match="ALLOWED_SHELL_BINARIES"):
        validate_shell_command(["/bin/bash", "-c", "whoami"])


def test_wb3_path5_non_iptables_single_arg_loop_1_iteration() -> None:
    # Arrange
    argv = [" /usr/bin/ps "]

    # Act
    cleaned = validate_shell_command(argv)

    # Assert
    assert cleaned == ["/usr/bin/ps"]


def test_wb3_path6_iptables_zero_flags_loop_0_iterations() -> None:
    # Arrange
    argv = ["iptables"]

    # Act
    cleaned = validate_shell_command(argv)

    # Assert
    assert cleaned == ["iptables"]


def test_wb3_path7_iptables_disallowed_flag_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation, match="Destructive iptables flag"):
        validate_shell_command(["iptables", "-F"])


def test_wb3_path8_iptables_safe_flags_loop_gt1_iterations() -> None:
    # Arrange
    argv = ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-j", "DROP"]

    # Act
    cleaned = validate_shell_command(argv)

    # Assert
    assert cleaned == argv


def test_wb3_path9_non_iptables_multi_arg_outer_loop_gt1() -> None:
    # Arrange
    argv = ["ps", "-ef"]

    # Act
    cleaned = validate_shell_command(argv)

    # Assert
    assert cleaned == ["ps", "-ef"]
