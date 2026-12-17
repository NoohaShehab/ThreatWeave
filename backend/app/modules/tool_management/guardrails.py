"""Security guardrails and input validators for SOC response tools."""

from __future__ import annotations

import ipaddress
import os
import re

_ASSET_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_USERNAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SHELL_METACHAR_PATTERN = re.compile(r"[;&|`$><\n\r]")

_ALWAYS_PROTECTED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_DEFAULT_PROTECTED_USERS = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "postgres",
        "redis",
        "www-data",
        "nobody",
        "systemd-network",
        "systemd-resolve",
    }
)

PROTECTED_PROCESS_NAMES = frozenset(
    {
        "init",
        "systemd",
        "sshd",
        "tailscaled",
        "postgres",
        "redis-server",
        "dockerd",
        "containerd",
        "apache2",
        "nginx",
    }
)

_PROTECTED_PROCESS_OWNERS = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "postgres",
        "redis",
        "systemd-network",
        "systemd-resolve",
    }
)

ALLOWED_SHELL_BINARIES = frozenset(
    {
        "iptables",
        "ufw",
        "ss",
        "ps",
        "who",
        "last",
        "id",
        "journalctl",
        "netstat",
    }
)

_DISALLOWED_IPTABLES_FLAGS = frozenset(
    {
        "-F",
        "--flush",
        "-X",
        "--delete-chain",
        "-P",
        "--policy",
    }
)


class GuardrailViolation(ValueError):
    """Raised when a tool invocation violates a SOC safety guardrail."""


def _configured_protected_networks() -> list[
    ipaddress.IPv4Network | ipaddress.IPv6Network
]:
    raw = os.getenv("ACTION_PROTECTED_CIDRS", "").strip()
    if not raw:
        return []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in raw.split(","):
        token = entry.strip()
        if not token:
            continue
        networks.append(ipaddress.ip_network(token, strict=False))
    return networks


def _configured_protected_ips() -> set[str]:
    raw = os.getenv("ACTION_PROTECTED_IPS", "").strip()
    if not raw:
        return set()
    return {
        str(ipaddress.ip_address(item.strip()))
        for item in raw.split(",")
        if item.strip()
    }


def validate_ip_target(ip_str: str) -> str:
    """Validate that `ip_str` is a well-formed IP and not a protected infrastructure IP."""

    candidate = ip_str.strip()
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise GuardrailViolation(f"Invalid IP address target: {ip_str!r}") from exc

    canonical = str(parsed)
    if canonical in _configured_protected_ips():
        raise GuardrailViolation(
            f"Target IP {canonical} is in ACTION_PROTECTED_IPS and cannot be modified."
        )

    for net in (*_ALWAYS_PROTECTED_NETWORKS, *_configured_protected_networks()):
        if parsed.version == net.version and parsed in net:
            raise GuardrailViolation(
                f"Target IP {canonical} falls inside protected range {net}."
            )

    return canonical


def validate_port(port: int) -> int:
    """Validate a TCP/UDP port number."""

    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise GuardrailViolation(f"Invalid network port: {port!r}")
    return port


def validate_pid(pid: int) -> int:
    """Validate a Linux process ID and block PID 0/1/negative broadcast kills."""

    if isinstance(pid, bool) or not isinstance(pid, int) or not (2 <= pid <= 4194304):
        raise GuardrailViolation(
            f"Invalid or protected PID {pid!r}; must be an integer between 2 and 4194304."
        )
    return pid


def validate_process_target(comm: str, user: str) -> None:
    """Block termination of critical system/management processes or protected owners."""

    proc_name = comm.strip().rsplit("/", maxsplit=1)[-1].lower()
    owner = user.strip().lower()
    if proc_name in PROTECTED_PROCESS_NAMES:
        raise GuardrailViolation(
            f"Process {comm!r} is a protected system/management service and cannot be terminated."
        )
    if owner in _PROTECTED_PROCESS_OWNERS:
        raise GuardrailViolation(
            f"Process {comm!r} owned by protected user {user!r} cannot be terminated."
        )


def validate_protocol(protocol: str) -> str:
    """Validate a firewall transport protocol."""

    normalized = protocol.strip().lower()
    if normalized not in ("tcp", "udp"):
        raise GuardrailViolation(
            f"Unsupported protocol {protocol!r}; expected 'tcp' or 'udp'."
        )
    return normalized


def validate_asset_name(asset: str) -> str:
    """Validate a host or asset identifier against safe hostname characters."""

    cleaned = asset.strip()
    if not _ASSET_PATTERN.match(cleaned):
        raise GuardrailViolation(f"Invalid asset/host identifier: {asset!r}")
    return cleaned


def validate_username(username: str) -> str:
    """Validate a target account name and block protected system accounts."""

    cleaned = username.strip()
    if not _USERNAME_PATTERN.match(cleaned):
        raise GuardrailViolation(f"Invalid username target: {username!r}")
    if cleaned in _DEFAULT_PROTECTED_USERS:
        raise GuardrailViolation(
            f"Account {cleaned!r} is a protected system account and cannot be altered."
        )
    return cleaned


def validate_shell_command(argv: list[str]) -> list[str]:
    """Validate an argv command against the SOC binary allowlist and metacharacter rules."""

    if not argv:
        raise GuardrailViolation("Shell command argv cannot be empty.")

    cleaned = [str(part).strip() for part in argv]
    if any(not part for part in cleaned):
        raise GuardrailViolation("Shell command arguments cannot be empty strings.")

    for part in cleaned:
        if _SHELL_METACHAR_PATTERN.search(part):
            raise GuardrailViolation(
                f"Disallowed shell metacharacter detected in argument: {part!r}"
            )

    binary = cleaned[0].rsplit("/", maxsplit=1)[-1]
    if binary not in ALLOWED_SHELL_BINARIES:
        raise GuardrailViolation(
            f"Binary {binary!r} is not in ALLOWED_SHELL_BINARIES: "
            f"{sorted(ALLOWED_SHELL_BINARIES)}"
        )

    if binary == "iptables":
        for flag in cleaned[1:]:
            if flag in _DISALLOWED_IPTABLES_FLAGS:
                raise GuardrailViolation(
                    f"Destructive iptables flag {flag!r} is blocked by guardrails."
                )

    return cleaned
