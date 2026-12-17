"""Tests for SOC response tool management, execution adapters, and guardrails."""

from __future__ import annotations

import asyncio

import pytest

from app.modules.tool_management import (
    DockerExecutionAdapter,
    DryRunExecutionAdapter,
    GuardrailViolation,
    LocalExecutionAdapter,
    SSHExecutionAdapter,
    SSHTargetConfig,
    build_default_tool_registry,
    create_execution_adapter,
    load_ssh_targets_from_env,
    validate_ip_target,
    validate_pid,
    validate_port,
    validate_shell_command,
    validate_username,
)


def test_guardrails_block_protected_and_invalid_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert validate_ip_target("185.220.101.42") == "185.220.101.42"
    assert validate_ip_target("192.0.2.10") == "192.0.2.10"

    for bad in ("127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "not-an-ip"):
        with pytest.raises(GuardrailViolation):
            validate_ip_target(bad)

    monkeypatch.setenv("ACTION_PROTECTED_IPS", "10.0.0.1")
    monkeypatch.setenv("ACTION_PROTECTED_CIDRS", "10.10.0.0/16")
    with pytest.raises(GuardrailViolation):
        validate_ip_target("10.0.0.1")
    with pytest.raises(GuardrailViolation):
        validate_ip_target("10.10.5.20")


def test_guardrails_block_dangerous_users_ports_and_shell() -> None:
    assert validate_username("jdoe") == "jdoe"
    for bad_user in ("root", "postgres", "bad;user", "UPPER"):
        with pytest.raises(GuardrailViolation):
            validate_username(bad_user)

    assert validate_port(443) == 443
    for bad_port in (0, 65536, -1):
        with pytest.raises(GuardrailViolation):
            validate_port(bad_port)

    assert validate_shell_command(["ss", "-tunap"]) == ["ss", "-tunap"]
    for bad_cmd in (
        [],
        ["rm", "-rf", "/"],
        ["bash", "-c", "id"],
        ["ps", "aux;id"],
        ["iptables", "-F"],
        ["iptables", "--flush"],
    ):
        with pytest.raises(GuardrailViolation):
            validate_shell_command(bad_cmd)


def test_block_and_unblock_ip_dry_run() -> None:
    adapter = DryRunExecutionAdapter()
    registry = build_default_tool_registry()

    result = asyncio.run(
        registry.invoke("block_ip", adapter, ip="185.220.101.42", ttl_seconds=1800)
    )
    assert result.success is True
    assert result.records[0].verified is True
    assert result.rollback is not None
    assert result.rollback.supported is True
    assert result.rollback.tool_name == "unblock_ip"
    assert adapter.executed_commands == [
        ["iptables", "-A", "INPUT", "-s", "185.220.101.42", "-j", "DROP"],
        ["iptables", "-C", "INPUT", "-s", "185.220.101.42", "-j", "DROP"],
    ]

    rb = asyncio.run(
        registry.invoke("unblock_ip", adapter, **result.rollback.arguments)
    )
    assert rb.success is True
    assert adapter.executed_commands[-1] == [
        "iptables",
        "-D",
        "INPUT",
        "-s",
        "185.220.101.42",
        "-j",
        "DROP",
    ]


def test_block_ip_fails_when_verification_fails() -> None:
    adapter = DryRunExecutionAdapter(fail_prefixes=("iptables -C",))
    registry = build_default_tool_registry()

    result = asyncio.run(registry.invoke("block_ip", adapter, ip="185.220.101.42"))
    assert result.success is False
    assert "verification failed" in result.summary.lower()


def test_firewall_telemetry_watch_and_restricted_shell() -> None:
    adapter = DryRunExecutionAdapter()
    registry = build_default_tool_registry()

    fw = asyncio.run(
        registry.invoke(
            "manage_firewall_rule",
            adapter,
            action="deny",
            ip="198.51.100.7",
            port=22,
            protocol="tcp",
        )
    )
    assert fw.success is True
    assert fw.rollback is not None

    tel = asyncio.run(
        registry.invoke("collect_telemetry", adapter, target="web-01", scope="network")
    )
    assert tel.success is True

    watch = asyncio.run(
        registry.invoke(
            "create_monitor_watch", adapter, target="jdoe", watch_type="account"
        )
    )
    assert watch.success is True

    sh = asyncio.run(
        registry.invoke("restricted_shell", adapter, argv=["ps", "aux"])
    )
    assert sh.success is True


def test_execution_adapter_factory() -> None:
    assert isinstance(create_execution_adapter("dry_run"), DryRunExecutionAdapter)
    assert isinstance(create_execution_adapter("docker"), DockerExecutionAdapter)
    assert isinstance(create_execution_adapter("local"), LocalExecutionAdapter)
    assert isinstance(create_execution_adapter("ssh"), SSHExecutionAdapter)
    with pytest.raises(ValueError):
        create_execution_adapter("invalid_mode")  # type: ignore[arg-type]


def test_ssh_targets_loading_and_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "ACTION_SSH_TARGETS",
        '{"fs-srv-01":{"host":"100.73.235.62","username":"m_hassan"},'
        '"web-server":{"host":"100.90.215.105","username":"web-server"}}',
    )
    monkeypatch.setenv("ACTION_SSH_PASSWORD", "test-pass")
    targets = load_ssh_targets_from_env()
    assert set(targets.keys()) == {"fs-srv-01", "web-server"}
    assert targets["web-server"].host == "100.90.215.105"

    adapter = SSHExecutionAdapter(targets=targets, default_target="fs-srv-01")
    scoped_web = adapter.for_target("web-server")
    assert scoped_web._resolve_target().host == "100.90.215.105"
    scoped_ip = adapter.for_target("100.73.235.62")
    assert scoped_ip._resolve_target().username == "m_hassan"


def test_ssh_adapter_executes_with_sudo(monkeypatch: pytest.MonkeyPatch) -> None:
    import paramiko

    recorded: dict[str, object] = {}

    class _FakeStream:
        def __init__(self, data: bytes = b"", rc: int = 0) -> None:
            self._data = data
            self.written: list[str] = []
            self.channel = type("_Ch", (), {"recv_exit_status": lambda _s: rc})()

        def write(self, text: str) -> None:
            self.written.append(text)

        def flush(self) -> None:
            pass

        def read(self) -> bytes:
            return self._data

    class _FakeSSHClient:
        def set_missing_host_key_policy(self, _policy: object) -> None:
            pass

        def connect(self, **kwargs: object) -> None:
            recorded["connect"] = kwargs

        def exec_command(self, cmd: str, **_kwargs: object):
            recorded["cmd"] = cmd
            stdin = _FakeStream()
            recorded["stdin"] = stdin
            return stdin, _FakeStream(b"ok", 0), _FakeStream(b"", 0)

        def close(self) -> None:
            recorded["closed"] = True

    monkeypatch.setattr(paramiko, "SSHClient", _FakeSSHClient)

    adapter = SSHExecutionAdapter(
        targets={
            "web-server": SSHTargetConfig(
                host="100.90.215.105",
                username="web-server",
                password="secret",
                elevation="sudo",
            )
        },
        default_target="web-server",
    )
    res = asyncio.run(
        adapter.run_command(["iptables", "-A", "INPUT", "-s", "192.0.2.50", "-j", "DROP"])
    )
    assert res.success is True
    assert res.mode == "ssh"
    assert recorded["cmd"] == "sudo -S -p '' iptables -A INPUT -s 192.0.2.50 -j DROP"
    assert recorded["stdin"].written == ["secret\n"]  # type: ignore[attr-defined]
    assert recorded["closed"] is True


def test_kill_process_and_pid_guardrail() -> None:
    assert validate_pid(4321) == 4321
    for bad_pid in (0, 1, -1, True, 5_000_000):
        with pytest.raises(GuardrailViolation):
            validate_pid(bad_pid)  # type: ignore[arg-type]

    adapter = DryRunExecutionAdapter()
    registry = build_default_tool_registry()

    with pytest.raises(GuardrailViolation):
        asyncio.run(registry.invoke("kill_process", adapter, pid=1))

    res = asyncio.run(
        registry.invoke("kill_process", adapter, pid=4321, signal="KILL")
    )
    assert res.success is True
    assert res.rollback is not None and res.rollback.supported is False
    assert adapter.executed_commands == [
        ["ps", "-p", "4321", "-o", "pid=,comm=,user="],
        ["kill", "-KILL", "4321"],
    ]


def test_disable_account_and_isolate_host_with_rollback() -> None:
    adapter = DryRunExecutionAdapter()
    registry = build_default_tool_registry()

    with pytest.raises(GuardrailViolation):
        asyncio.run(registry.invoke("disable_account", adapter, username="root"))

    dis = asyncio.run(registry.invoke("disable_account", adapter, username="jdoe"))
    assert dis.success is True
    assert dis.rollback is not None and dis.rollback.tool_name == "enable_account"
    en = asyncio.run(
        registry.invoke("enable_account", adapter, **dis.rollback.arguments)
    )
    assert en.success is True

    iso = asyncio.run(registry.invoke("isolate_host", adapter, target="web-server"))
    assert iso.success is True
    assert iso.rollback is not None and iso.rollback.tool_name == "unisolate_host"
    assert adapter.executed_commands[-1] == ["iptables", "-A", "INPUT", "-j", "DROP"]
    uniso = asyncio.run(
        registry.invoke("unisolate_host", adapter, **iso.rollback.arguments)
    )
    assert uniso.success is True
    assert len(uniso.records) == 3
    assert [r.tool_name for r in uniso.records] == [
        "remove_isolate_drop",
        "remove_allow_ssh",
        "remove_allow_established",
    ]


def test_kill_process_blocks_protected_services_and_allows_www_data_shell() -> None:
    registry = build_default_tool_registry()

    sshd_adapter = DryRunExecutionAdapter(
        simulated_stdout={"ps -p 555 -o pid=,comm=,user=": "555 sshd root"}
    )
    with pytest.raises(GuardrailViolation):
        asyncio.run(registry.invoke("kill_process", sshd_adapter, pid=555))

    shell_adapter = DryRunExecutionAdapter(
        simulated_stdout={"ps -p 4321 -o pid=,comm=,user=": "4321 nc www-data"}
    )
    ok = asyncio.run(registry.invoke("kill_process", shell_adapter, pid=4321))
    assert ok.success is True
