"""Phase 2 & 4 Black-Box automated tests for security guardrails and auth primitives."""

from __future__ import annotations

import os
import time
from datetime import datetime, timedelta, timezone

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
    validate_asset_name,
    validate_ip_target,
    validate_pid,
    validate_port,
    validate_protocol,
    validate_username,
)


@pytest.fixture(scope="module")
def module_env_guard():
    """Module-level setup/teardown ensuring guardrail env vars start clean."""
    prev_ips = os.environ.pop("ACTION_PROTECTED_IPS", None)
    prev_cidrs = os.environ.pop("ACTION_PROTECTED_CIDRS", None)
    yield
    if prev_ips is not None:
        os.environ["ACTION_PROTECTED_IPS"] = prev_ips
    else:
        os.environ.pop("ACTION_PROTECTED_IPS", None)
    if prev_cidrs is not None:
        os.environ["ACTION_PROTECTED_CIDRS"] = prev_cidrs
    else:
        os.environ.pop("ACTION_PROTECTED_CIDRS", None)


@pytest.fixture(autouse=True)
def reset_protected_env(monkeypatch: pytest.MonkeyPatch, module_env_guard):
    """Per-test setup/teardown isolating protected IP/CIDR environment variables."""
    monkeypatch.delenv("ACTION_PROTECTED_IPS", raising=False)
    monkeypatch.delenv("ACTION_PROTECTED_CIDRS", raising=False)
    yield


# ---------------------------------------------------------------------------
# Suite A: Guardrails (EP, BVA, Functional, Non-Functional Security)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_ip", "expected"),
    [
        ("203.0.113.45", "203.0.113.45"),  # E1: Valid public IPv4
        ("  198.51.100.10  ", "198.51.100.10"),  # E1: Valid IPv4 with whitespace
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),  # E2: Valid IPv6 canonicalized
    ],
)
def test_bb_ip_target_valid_partitions(raw_ip: str, expected: str) -> None:
    # Arrange
    candidate = raw_ip

    # Act
    result = validate_ip_target(candidate)

    # Assert
    assert result == expected


@pytest.mark.parametrize(
    "invalid_ip",
    [
        "not-an-ip",  # E3: Malformed string
        "999.999.999.999",  # E3: Out-of-range octet
        "127.0.0.1",  # E4: Protected loopback IPv4
        "169.254.169.254",  # E4: Protected cloud metadata link-local
        "::1",  # E4: Protected loopback IPv6
        "fe80::1",  # E4: Protected IPv6 link-local
    ],
)
def test_bb_ip_target_invalid_and_protected_partitions(invalid_ip: str) -> None:
    # Arrange
    candidate = invalid_ip

    # Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_ip_target(candidate)


def test_bb_ip_target_env_protected_ip_and_cidr(monkeypatch: pytest.MonkeyPatch) -> None:
    # Arrange
    monkeypatch.setenv("ACTION_PROTECTED_IPS", "10.0.0.5")
    monkeypatch.setenv("ACTION_PROTECTED_CIDRS", "172.16.0.0/16, ")

    # Act / Assert
    with pytest.raises(GuardrailViolation, match="ACTION_PROTECTED_IPS"):
        validate_ip_target("10.0.0.5")
    with pytest.raises(GuardrailViolation, match="protected range"):
        validate_ip_target("172.16.42.9")


@pytest.mark.parametrize("port", [1, 2, 443, 65534, 65535])
def test_bb_port_bva_valid_boundaries(port: int) -> None:
    # Arrange
    candidate = port

    # Act
    result = validate_port(candidate)

    # Assert
    assert result == candidate


@pytest.mark.parametrize("port", [0, -1, 65536, True, False, "80"])
def test_bb_port_bva_invalid_boundaries_and_types(port: object) -> None:
    # Arrange
    candidate = port

    # Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_port(candidate)  # type: ignore[arg-type]


@pytest.mark.parametrize("pid", [2, 3, 1024, 4194303, 4194304])
def test_bb_pid_bva_valid_boundaries(pid: int) -> None:
    # Arrange
    candidate = pid

    # Act
    result = validate_pid(candidate)

    # Assert
    assert result == candidate


@pytest.mark.parametrize("pid", [-1, 0, 1, 4194305, True, "100"])
def test_bb_pid_bva_blocks_init_broadcast_and_overflow(pid: object) -> None:
    # Arrange
    candidate = pid

    # Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_pid(candidate)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw_proto", "expected"),
    [("tcp", "tcp"), (" UDP ", "udp")],
)
def test_bb_protocol_valid(raw_proto: str, expected: str) -> None:
    # Arrange / Act
    result = validate_protocol(raw_proto)

    # Assert
    assert result == expected


def test_bb_protocol_invalid_raises() -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_protocol("icmp")


@pytest.mark.parametrize("asset", ["a", "web-01.prod_eu", "x" * 128])
def test_bb_asset_name_bva_valid(asset: str) -> None:
    # Arrange / Act
    result = validate_asset_name(asset)

    # Assert
    assert result == asset


@pytest.mark.parametrize("asset", ["", "-badstart", "web;rm -rf /", "x" * 129])
def test_bb_asset_name_bva_invalid(asset: str) -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_asset_name(asset)


@pytest.mark.parametrize("username", ["a", "soc_analyst-1", "u" * 32])
def test_bb_username_bva_valid(username: str) -> None:
    # Arrange / Act
    result = validate_username(username)

    # Assert
    assert result == username


@pytest.mark.parametrize(
    "username",
    ["", "root", "postgres", "www-data", "Admin", "1bad", "u" * 33],
)
def test_bb_username_bva_and_protected_accounts(username: str) -> None:
    # Arrange / Act / Assert
    with pytest.raises(GuardrailViolation):
        validate_username(username)


# ---------------------------------------------------------------------------
# Suite B: Auth Security (Password Hashing & JWT BVA / Security / Latency)
# ---------------------------------------------------------------------------


def test_bb_password_bva_72_bytes_vs_73_bytes_and_multibyte_utf8() -> None:
    # Arrange
    exact_max = "A" * 72
    over_max = "A" * 73
    # 19 four-byte emojis = 76 UTF-8 bytes even though len(str) == 19
    multibyte_over = "🔒" * 19

    # Act
    hashed = hash_password(exact_max)

    # Assert
    assert verify_password(exact_max, hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password(over_max, hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password("abc", "not-a-valid-bcrypt-hash") is False

    with pytest.raises(ValueError, match="72 bytes"):
        hash_password(over_max)
    with pytest.raises(ValueError, match="72 bytes"):
        hash_password(multibyte_over)
    with pytest.raises(ValueError, match="empty"):
        hash_password("")


def test_bb_jwt_create_and_decode_security_boundaries() -> None:
    # Arrange
    secret = "super-secret-signing-key-32-bytes-minimum"
    now = datetime.now(timezone.utc)

    # Act
    token, expires_in = create_access_token(
        "user-42",
        "soc_analyst",
        secret=secret,
        expires_minutes=15,
        now=now,
    )
    payload = decode_token(token, secret=secret)

    # Assert
    assert expires_in == 900
    assert payload["sub"] == "user-42"
    assert payload["role"] == "soc_analyst"

    # Tampered signature / wrong secret
    with pytest.raises(TokenError, match="Invalid session token"):
        decode_token(token, secret="wrong-secret-key-different-value-here")

    # Expired token
    expired_token, _ = create_access_token(
        "user-42",
        "admin",
        secret=secret,
        expires_minutes=1,
        now=now - timedelta(minutes=5),
    )
    with pytest.raises(TokenError, match="Session expired"):
        decode_token(expired_token, secret=secret)

    # Empty secret on creation
    with pytest.raises(TokenError, match="not configured"):
        create_access_token("user-42", "admin", secret="")


def test_bb_jwt_decode_latency_sla() -> None:
    # Arrange
    secret = "super-secret-signing-key-32-bytes-minimum"
    token, _ = create_access_token("perf-user", "admin", secret=secret)

    # Act
    start = time.perf_counter()
    for _ in range(50):
        decode_token(token, secret=secret)
    elapsed = time.perf_counter() - start

    # Assert: 50 JWT verifications must complete well under 0.5s
    assert elapsed < 0.5


@pytest.mark.skip(
    reason="Requires live Linux host with iptables binary; Windows dev/CI environment uses dry_run mode."
)
def test_bb_live_iptables_execution_linux_only() -> None:
    # Arrange / Act / Assert
    assert False
