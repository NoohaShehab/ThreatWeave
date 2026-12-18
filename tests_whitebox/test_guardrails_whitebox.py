
import pytest

from app.modules.tool_management.guardrails import (
    GuardrailViolation,
    validate_ip_target,
)


def test_invalid_ip():
    with pytest.raises(GuardrailViolation):
        validate_ip_target("not-an-ip")


def test_explicit_protected_ip(monkeypatch):
    monkeypatch.setenv("ACTION_PROTECTED_IPS", "8.8.8.8")

    with pytest.raises(GuardrailViolation):
        validate_ip_target("8.8.8.8")


def test_always_protected_network():
    with pytest.raises(GuardrailViolation):
        validate_ip_target("127.0.0.1")


def test_configured_protected_cidr(monkeypatch):
    monkeypatch.setenv("ACTION_PROTECTED_CIDRS", "203.0.113.0/24")

    with pytest.raises(GuardrailViolation):
        validate_ip_target("203.0.113.10")


def test_valid_ipv4():
    assert validate_ip_target("8.8.8.8") == "8.8.8.8"


def test_valid_ipv6():
    result = validate_ip_target("2001:4860:4860::8888")

    assert result == "2001:4860:4860::8888"


def test_ip_with_spaces():
    result = validate_ip_target(" 8.8.8.8 ")

    assert result == "8.8.8.8"


def test_different_ip_version_network(monkeypatch):
    monkeypatch.setenv(
        "ACTION_PROTECTED_CIDRS",
        "2001:db8::/32"
    )

    result = validate_ip_target("8.8.8.8")

    assert result == "8.8.8.8"


def test_ip_outside_configured_network(monkeypatch):
    monkeypatch.setenv(
        "ACTION_PROTECTED_CIDRS",
        "203.0.113.0/24"
    )

    result = validate_ip_target("8.8.8.8")

    assert result == "8.8.8.8"
