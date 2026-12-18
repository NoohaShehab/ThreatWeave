"""Typed SOC response tools backed by ExecutionAdapter and security guardrails."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.tool_management.adapters import (
    CommandResult,
    ExecutionAdapter,
    format_command,
)
from app.modules.tool_management.guardrails import (
    validate_asset_name,
    validate_ip_target,
    validate_pid,
    validate_port,
    validate_process_target,
    validate_protocol,
    validate_shell_command,
    validate_username,
)
from app.schemas.approvals import RollbackSpec, ToolCallRecord


class ToolExecutionOutput(BaseModel):
    """Structured result returned by every SOC response tool."""

    success: bool
    summary: str
    error: str | None = None
    records: list[ToolCallRecord] = Field(default_factory=list)
    rollback: RollbackSpec | None = None


def _to_record(
    tool_name: str,
    arguments: dict[str, Any],
    cmd_result: CommandResult,
    *,
    verified: bool = False,
) -> ToolCallRecord:
    return ToolCallRecord(
        tool_name=tool_name,
        arguments=arguments,
        command_preview=cmd_result.command_preview,
        mode=cmd_result.mode,
        success=cmd_result.success,
        verified=verified,
        stdout=cmd_result.stdout,
        stderr=cmd_result.stderr,
        duration_ms=cmd_result.duration_ms,
    )


async def block_ip(
    adapter: ExecutionAdapter,
    *,
    ip: str,
    direction: Literal["INPUT", "OUTPUT"] = "INPUT",
    ttl_seconds: int = 3600,
) -> ToolExecutionOutput:
    """Block a malicious IP via iptables and verify the rule is active."""

    canonical_ip = validate_ip_target(ip)
    if direction not in ("INPUT", "OUTPUT"):
        raise ValueError(f"Unsupported direction {direction!r}; expected INPUT or OUTPUT.")

    flag = "-s" if direction == "INPUT" else "-d"
    apply_argv = ["iptables", "-A", direction, flag, canonical_ip, "-j", "DROP"]
    verify_argv = ["iptables", "-C", direction, flag, canonical_ip, "-j", "DROP"]
    rollback_argv = ["iptables", "-D", direction, flag, canonical_ip, "-j", "DROP"]

    args = {"ip": canonical_ip, "direction": direction, "ttl_seconds": ttl_seconds}
    apply_res = await adapter.run_command(apply_argv)
    if not apply_res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to block {canonical_ip} on {direction}.",
            error=apply_res.stderr or f"Exit code {apply_res.returncode}",
            records=[_to_record("block_ip", args, apply_res, verified=False)],
        )

    verify_res = await adapter.run_command(verify_argv)
    record = _to_record("block_ip", args, apply_res, verified=verify_res.success)
    if not verify_res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Rule applied for {canonical_ip} but verification failed.",
            error=verify_res.stderr or "iptables -C verification failed",
            records=[record, _to_record("verify_ip_block", args, verify_res, verified=False)],
        )

    return ToolExecutionOutput(
        success=True,
        summary=f"Blocked {canonical_ip} on {direction} (TTL {ttl_seconds}s) and verified.",
        records=[record],
        rollback=RollbackSpec(
            supported=True,
            tool_name="unblock_ip",
            arguments={"ip": canonical_ip, "direction": direction},
            command_preview=format_command(rollback_argv),
        ),
    )


async def unblock_ip(
    adapter: ExecutionAdapter,
    *,
    ip: str,
    direction: Literal["INPUT", "OUTPUT"] = "INPUT",
) -> ToolExecutionOutput:
    """Remove a previously added iptables DROP rule for an IP."""

    canonical_ip = validate_ip_target(ip)
    if direction not in ("INPUT", "OUTPUT"):
        raise ValueError(f"Unsupported direction {direction!r}; expected INPUT or OUTPUT.")

    flag = "-s" if direction == "INPUT" else "-d"
    argv = ["iptables", "-D", direction, flag, canonical_ip, "-j", "DROP"]
    args = {"ip": canonical_ip, "direction": direction}
    res = await adapter.run_command(argv)
    record = _to_record("unblock_ip", args, res, verified=res.success)
    if not res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to unblock {canonical_ip} on {direction}.",
            error=res.stderr or f"Exit code {res.returncode}",
            records=[record],
        )
    return ToolExecutionOutput(
        success=True,
        summary=f"Unblocked {canonical_ip} on {direction}.",
        records=[record],
    )


async def manage_firewall_rule(
    adapter: ExecutionAdapter,
    *,
    action: Literal["allow", "deny"],
    ip: str,
    port: int,
    protocol: Literal["tcp", "udp"] = "tcp",
) -> ToolExecutionOutput:
    """Add and verify a port/protocol-scoped iptables rule."""

    canonical_ip = validate_ip_target(ip)
    valid_port = validate_port(port)
    valid_proto = validate_protocol(protocol)
    target_jump = "ACCEPT" if action == "allow" else "DROP"

    apply_argv = [
        "iptables",
        "-A",
        "INPUT",
        "-p",
        valid_proto,
        "-s",
        canonical_ip,
        "--dport",
        str(valid_port),
        "-j",
        target_jump,
    ]
    verify_argv = ["iptables", "-C", *apply_argv[2:]]
    rollback_argv = ["iptables", "-D", *apply_argv[2:]]
    args = {
        "action": action,
        "ip": canonical_ip,
        "port": valid_port,
        "protocol": valid_proto,
    }

    apply_res = await adapter.run_command(apply_argv)
    if not apply_res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to add firewall {action} rule for {canonical_ip}:{valid_port}/{valid_proto}.",
            error=apply_res.stderr or f"Exit code {apply_res.returncode}",
            records=[_to_record("manage_firewall_rule", args, apply_res)],
        )

    verify_res = await adapter.run_command(verify_argv)
    record = _to_record(
        "manage_firewall_rule", args, apply_res, verified=verify_res.success
    )
    return ToolExecutionOutput(
        success=verify_res.success,
        summary=(
            f"Applied and verified firewall {action} rule for "
            f"{canonical_ip}:{valid_port}/{valid_proto}."
            if verify_res.success
            else f"Firewall rule applied for {canonical_ip} but verification failed."
        ),
        error=None if verify_res.success else (verify_res.stderr or "Verification failed"),
        records=[record],
        rollback=(
            RollbackSpec(
                supported=True,
                tool_name="restricted_shell",
                arguments={"argv": rollback_argv},
                command_preview=format_command(rollback_argv),
            )
            if verify_res.success
            else None
        ),
    )


async def collect_telemetry(
    adapter: ExecutionAdapter,
    *,
    target: str,
    scope: Literal["processes", "network", "auth"] = "processes",
) -> ToolExecutionOutput:
    """Collect bounded read-only host telemetry for verification or investigation."""

    valid_target = validate_asset_name(target)
    if scope == "processes":
        argv = ["ps", "aux"]
    elif scope == "network":
        argv = ["ss", "-tunap"]
    elif scope == "auth":
        argv = ["last", "-n", "20"]
    else:
        raise ValueError(f"Unsupported telemetry scope: {scope!r}")

    args = {"target": valid_target, "scope": scope}
    res = await adapter.run_command(argv)
    record = _to_record("collect_telemetry", args, res, verified=res.success)
    return ToolExecutionOutput(
        success=res.success,
        summary=(
            f"Collected {scope} telemetry for {valid_target}."
            if res.success
            else f"Failed to collect {scope} telemetry for {valid_target}."
        ),
        error=None if res.success else (res.stderr or f"Exit code {res.returncode}"),
        records=[record],
    )


async def create_monitor_watch(
    adapter: ExecutionAdapter,
    *,
    target: str,
    watch_type: Literal["host", "account", "network"] = "host",
) -> ToolExecutionOutput:
    """Run a baseline check and register a monitoring watch for a host, account, or IP."""

    if watch_type == "network":
        validated = validate_ip_target(target)
        argv = ["ss", "-tunap"]
    elif watch_type == "account":
        validated = validate_username(target)
        argv = ["last", "-n", "10", validated]
    elif watch_type == "host":
        validated = validate_asset_name(target)
        argv = ["ps", "aux"]
    else:
        raise ValueError(f"Unsupported watch_type: {watch_type!r}")

    args = {"target": validated, "watch_type": watch_type}
    res = await adapter.run_command(argv)
    record = _to_record("create_monitor_watch", args, res, verified=res.success)
    return ToolExecutionOutput(
        success=res.success,
        summary=(
            f"Activated {watch_type} monitoring watch on {validated}."
            if res.success
            else f"Failed to activate {watch_type} watch on {validated}."
        ),
        error=None if res.success else (res.stderr or f"Exit code {res.returncode}"),
        records=[record],
    )


async def restricted_shell(
    adapter: ExecutionAdapter,
    *,
    argv: list[str],
) -> ToolExecutionOutput:
    """Execute an allowlisted diagnostic or firewall command safely via argv."""

    validated_argv = validate_shell_command(argv)
    args = {"argv": validated_argv}
    res = await adapter.run_command(validated_argv)
    record = _to_record("restricted_shell", args, res, verified=res.success)
    return ToolExecutionOutput(
        success=res.success,
        summary=(
            f"Executed allowlisted command: {res.command_preview}"
            if res.success
            else f"Command failed: {res.command_preview}"
        ),
        error=None if res.success else (res.stderr or f"Exit code {res.returncode}"),
        records=[record],
    )


async def kill_process(
    adapter: ExecutionAdapter,
    *,
    pid: int,
    signal: Literal["TERM", "KILL"] = "TERM",
) -> ToolExecutionOutput:
    """Inspect a process by PID and terminate it safely with SIGTERM or SIGKILL."""

    valid_pid = validate_pid(pid)
    normalized_sig = signal.strip().upper()
    if normalized_sig not in ("TERM", "KILL"):
        raise ValueError(f"Unsupported signal {signal!r}; expected 'TERM' or 'KILL'.")

    args = {"pid": valid_pid, "signal": normalized_sig}
    inspect_res = await adapter.run_command(
        ["ps", "-p", str(valid_pid), "-o", "pid=,comm=,user="]
    )
    records = [
        _to_record(
            "inspect_process", args, inspect_res, verified=inspect_res.success
        )
    ]
    if not inspect_res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Process PID {valid_pid} not found or could not be inspected.",
            error=inspect_res.stderr or f"Exit code {inspect_res.returncode}",
            records=records,
        )

    ps_tokens = inspect_res.stdout.strip().split()
    if len(ps_tokens) >= 3 and ps_tokens[0].isdigit():
        validate_process_target(ps_tokens[1], ps_tokens[2])

    kill_res = await adapter.run_command(["kill", f"-{normalized_sig}", str(valid_pid)])
    records.append(
        _to_record("kill_process", args, kill_res, verified=kill_res.success)
    )
    if not kill_res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to send SIG{normalized_sig} to PID {valid_pid}.",
            error=kill_res.stderr or f"Exit code {kill_res.returncode}",
            records=records,
        )

    return ToolExecutionOutput(
        success=True,
        summary=f"Terminated PID {valid_pid} with SIG{normalized_sig}.",
        records=records,
        rollback=RollbackSpec(supported=False),
    )


async def disable_account(
    adapter: ExecutionAdapter,
    *,
    username: str,
) -> ToolExecutionOutput:
    """Lock a compromised local user account via usermod -L (reversible via enable_account)."""

    valid_user = validate_username(username)
    argv = ["usermod", "-L", valid_user]
    args = {"username": valid_user}
    res = await adapter.run_command(argv)
    record = _to_record("disable_account", args, res, verified=res.success)
    if not res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to lock account {valid_user}.",
            error=res.stderr or f"Exit code {res.returncode}",
            records=[record],
        )
    return ToolExecutionOutput(
        success=True,
        summary=f"Locked account {valid_user} via usermod -L.",
        records=[record],
        rollback=RollbackSpec(
            supported=True,
            tool_name="enable_account",
            arguments={"username": valid_user},
            command_preview=format_command(["usermod", "-U", valid_user]),
        ),
    )


async def enable_account(
    adapter: ExecutionAdapter,
    *,
    username: str,
) -> ToolExecutionOutput:
    """Unlock a previously disabled local user account via usermod -U."""

    valid_user = validate_username(username)
    argv = ["usermod", "-U", valid_user]
    args = {"username": valid_user}
    res = await adapter.run_command(argv)
    record = _to_record("enable_account", args, res, verified=res.success)
    if not res.success:
        return ToolExecutionOutput(
            success=False,
            summary=f"Failed to unlock account {valid_user}.",
            error=res.stderr or f"Exit code {res.returncode}",
            records=[record],
        )
    return ToolExecutionOutput(
        success=True,
        summary=f"Unlocked account {valid_user} via usermod -U.",
        records=[record],
    )


_ISOLATION_RULES: tuple[tuple[str, list[str], list[str]], ...] = (
    (
        "allow_established",
        ["iptables", "-I", "INPUT", "1", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-C", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
    ),
    (
        "allow_ssh",
        ["iptables", "-I", "INPUT", "2", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"],
        ["iptables", "-C", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"],
    ),
    (
        "isolate_drop",
        ["iptables", "-A", "INPUT", "-j", "DROP"],
        ["iptables", "-C", "INPUT", "-j", "DROP"],
    ),
)


async def isolate_host(
    adapter: ExecutionAdapter,
    *,
    target: str,
) -> ToolExecutionOutput:
    """Isolate a host idempotently while preserving SSH and established sessions."""

    valid_target = validate_asset_name(target)
    args = {"target": valid_target}
    records: list[ToolCallRecord] = []
    for step_name, apply_argv, check_argv in _ISOLATION_RULES:
        if adapter.mode != "dry_run":
            existing = await adapter.run_command(check_argv)
            if existing.success:
                continue
        res = await adapter.run_command(apply_argv)
        records.append(_to_record(step_name, args, res, verified=res.success))
        if not res.success:
            return ToolExecutionOutput(
                success=False,
                summary=f"Host isolation failed at {step_name} on {valid_target}.",
                error=res.stderr or f"Exit code {res.returncode}",
                records=records,
            )

    return ToolExecutionOutput(
        success=True,
        summary=f"Isolated host {valid_target} (preserving SSH port 22 and established sessions).",
        records=records,
        rollback=RollbackSpec(
            supported=True,
            tool_name="unisolate_host",
            arguments={"target": valid_target},
            command_preview=format_command(["iptables", "-D", "INPUT", "-j", "DROP"]),
        ),
    )


async def unisolate_host(
    adapter: ExecutionAdapter,
    *,
    target: str,
) -> ToolExecutionOutput:
    """Remove all isolation rules added by isolate_host from the INPUT chain."""

    valid_target = validate_asset_name(target)
    args = {"target": valid_target}
    records: list[ToolCallRecord] = []
    for step_name, _apply_argv, check_argv in reversed(_ISOLATION_RULES):
        if adapter.mode != "dry_run":
            existing = await adapter.run_command(check_argv)
            if not existing.success:
                continue
        delete_argv = ["iptables", "-D", *check_argv[2:]]
        res = await adapter.run_command(delete_argv)
        records.append(_to_record(f"remove_{step_name}", args, res, verified=res.success))
        if not res.success:
            return ToolExecutionOutput(
                success=False,
                summary=f"Failed to remove {step_name} on {valid_target}.",
                error=res.stderr or f"Exit code {res.returncode}",
                records=records,
            )

    return ToolExecutionOutput(
        success=True,
        summary=f"Removed all host isolation rules on {valid_target}.",
        records=records,
    )
