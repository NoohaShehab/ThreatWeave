"""Execution adapters for running SOC response tools safely across environments."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import time
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from app.schemas.approvals import ExecutionMode


class CommandResult(BaseModel):
    """Structured output returned by an ExecutionAdapter."""

    success: bool
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    duration_ms: float = Field(default=0.0, ge=0.0)
    mode: ExecutionMode = "dry_run"
    command_preview: str = ""


class ExecutionAdapter(Protocol):
    """Contract for executing bounded argv commands in a target environment."""

    mode: ExecutionMode

    async def run_command(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 15.0,
    ) -> CommandResult: ...


def format_command(argv: list[str]) -> str:
    """Format an argument vector into a readable, shell-quoted preview."""

    return " ".join(shlex.quote(part) for part in argv)


class DryRunExecutionAdapter:
    """Simulates tool execution without modifying any host or network state."""

    mode: ExecutionMode = "dry_run"

    def __init__(
        self,
        *,
        fail_prefixes: tuple[str, ...] = (),
        simulated_stdout: dict[str, str] | None = None,
    ) -> None:
        self.executed_commands: list[list[str]] = []
        self._fail_prefixes = fail_prefixes
        self._simulated_stdout = simulated_stdout or {}

    async def run_command(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 15.0,
    ) -> CommandResult:
        del timeout_seconds
        preview = format_command(argv)
        self.executed_commands.append(list(argv))

        for prefix in self._fail_prefixes:
            if preview.startswith(prefix):
                return CommandResult(
                    success=False,
                    returncode=1,
                    stderr=f"[dry_run] Simulated failure for: {preview}",
                    duration_ms=0.5,
                    mode=self.mode,
                    command_preview=preview,
                )

        stdout = self._simulated_stdout.get(
            preview, f"[dry_run] Simulated OK: {preview}"
        )
        return CommandResult(
            success=True,
            returncode=0,
            stdout=stdout,
            duration_ms=0.5,
            mode=self.mode,
            command_preview=preview,
        )


async def _exec_subprocess(
    full_argv: list[str],
    *,
    mode: ExecutionMode,
    preview: str,
    timeout_seconds: float,
) -> CommandResult:
    """Execute an argv list without shell=True and enforce a strict timeout."""

    started = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *full_argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        elapsed = (time.perf_counter() - started) * 1000.0
        return CommandResult(
            success=False,
            returncode=127,
            stderr=f"Executable not found: {exc}",
            duration_ms=elapsed,
            mode=mode,
            command_preview=preview,
        )

    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        elapsed = (time.perf_counter() - started) * 1000.0
        return CommandResult(
            success=False,
            returncode=124,
            stderr=f"Command timed out after {timeout_seconds:.1f}s",
            duration_ms=elapsed,
            mode=mode,
            command_preview=preview,
        )

    elapsed = (time.perf_counter() - started) * 1000.0
    return CommandResult(
        success=proc.returncode == 0,
        returncode=proc.returncode if proc.returncode is not None else 1,
        stdout=stdout_b.decode("utf-8", errors="replace").strip(),
        stderr=stderr_b.decode("utf-8", errors="replace").strip(),
        duration_ms=elapsed,
        mode=mode,
        command_preview=preview,
    )


class DockerExecutionAdapter:
    """Executes bounded commands inside a target Docker container via `docker exec`."""

    mode: ExecutionMode = "docker"

    def __init__(self, container_name: str | None = None) -> None:
        self.container_name = (
            container_name
            or os.getenv("ACTION_DOCKER_CONTAINER", "threatweave-target").strip()
        )

    async def run_command(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 15.0,
    ) -> CommandResult:
        full_argv = ["docker", "exec", self.container_name, *argv]
        return await _exec_subprocess(
            full_argv,
            mode=self.mode,
            preview=format_command(full_argv),
            timeout_seconds=timeout_seconds,
        )


class LocalExecutionAdapter:
    """Executes bounded commands directly on the local host (Linux target)."""

    mode: ExecutionMode = "local"

    async def run_command(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 15.0,
    ) -> CommandResult:
        return await _exec_subprocess(
            argv,
            mode=self.mode,
            preview=format_command(argv),
            timeout_seconds=timeout_seconds,
        )


_PRIVILEGED_BINARIES = frozenset({"iptables", "ufw", "kill", "ss", "usermod", "pkill"})


class SSHTargetConfig(BaseModel):
    """Connection and elevation settings for a remote Linux SSH target."""

    host: str
    port: int = Field(default=22, ge=1, le=65535)
    username: str
    password: str | None = None
    root_password: str | None = None
    key_filename: str | None = None
    elevation: Literal["sudo", "su", "none"] = "sudo"


def load_ssh_targets_from_env() -> dict[str, SSHTargetConfig]:
    """Load SSH target definitions from ACTION_SSH_TARGETS and/or ACTION_SSH_HOST."""

    targets: dict[str, SSHTargetConfig] = {}
    default_pw = os.getenv("ACTION_SSH_PASSWORD") or None
    default_root_pw = os.getenv("ACTION_SSH_ROOT_PASSWORD") or default_pw
    default_key = os.getenv("ACTION_SSH_KEY_PATH") or None
    default_port = int(os.getenv("ACTION_SSH_PORT", "22"))
    default_elevation = (
        os.getenv("ACTION_SSH_ELEVATION", "sudo").strip().lower() or "sudo"
    )
    if default_elevation not in ("sudo", "su", "none"):
        default_elevation = "sudo"

    raw_targets = os.getenv("ACTION_SSH_TARGETS", "").strip()
    if raw_targets:
        parsed = json.loads(raw_targets)
        if not isinstance(parsed, dict):
            raise ValueError("ACTION_SSH_TARGETS must be a JSON object.")
        for alias, cfg in parsed.items():
            if not isinstance(cfg, dict):
                raise ValueError(f"SSH target {alias!r} must be a JSON object.")
            merged = {
                "port": default_port,
                "password": default_pw,
                "root_password": default_root_pw,
                "key_filename": default_key,
                "elevation": default_elevation,
                **cfg,
            }
            targets[str(alias)] = SSHTargetConfig.model_validate(merged)

    single_host = os.getenv("ACTION_SSH_HOST", "").strip()
    single_user = os.getenv("ACTION_SSH_USER", "").strip()
    if single_host and single_user and "default" not in targets:
        targets["default"] = SSHTargetConfig(
            host=single_host,
            port=default_port,
            username=single_user,
            password=default_pw,
            root_password=default_root_pw,
            key_filename=default_key,
            elevation=default_elevation,  # type: ignore[arg-type]
        )
    return targets


class SSHExecutionAdapter:
    """Executes bounded commands on remote Linux targets over SSH using Paramiko."""

    mode: ExecutionMode = "ssh"

    def __init__(
        self,
        *,
        targets: dict[str, SSHTargetConfig] | None = None,
        default_target: str | None = None,
        selected_target: str | None = None,
    ) -> None:
        self._targets = (
            targets if targets is not None else load_ssh_targets_from_env()
        )
        self._default_target = default_target or os.getenv(
            "ACTION_SSH_DEFAULT_TARGET", ""
        ).strip() or (next(iter(self._targets)) if self._targets else None)
        self._selected_target = selected_target or self._default_target

    @property
    def target_names(self) -> list[str]:
        return list(self._targets.keys())

    def for_target(self, target_hint: str | None) -> "SSHExecutionAdapter":
        """Return an adapter view bound to a matching target alias or host IP."""

        if not target_hint or not self._targets:
            return self
        hint = target_hint.strip()
        if hint in self._targets:
            return SSHExecutionAdapter(
                targets=self._targets,
                default_target=self._default_target,
                selected_target=hint,
            )
        for alias, cfg in self._targets.items():
            if cfg.host == hint or alias.lower() in hint.lower():
                return SSHExecutionAdapter(
                    targets=self._targets,
                    default_target=self._default_target,
                    selected_target=alias,
                )
        return self

    def _resolve_target(self) -> SSHTargetConfig:
        key = self._selected_target or self._default_target
        if not key or key not in self._targets:
            raise ValueError(
                "No SSH target configured. Set ACTION_SSH_TARGETS or ACTION_SSH_HOST/USER."
            )
        return self._targets[key]

    def _run_sync(
        self,
        argv: list[str],
        *,
        timeout_seconds: float,
    ) -> CommandResult:
        import paramiko

        target = self._resolve_target()
        cmd_str = format_command(argv)
        binary = argv[0].rsplit("/", maxsplit=1)[-1]
        needs_root = binary in _PRIVILEGED_BINARIES and target.username != "root"

        remote_cmd = cmd_str
        stdin_payload: str | None = None
        use_pty = False
        if needs_root and target.elevation == "sudo":
            remote_cmd = f"sudo -S -p '' {cmd_str}"
            if target.password:
                stdin_payload = f"{target.password}\n"
        elif needs_root and target.elevation == "su":
            remote_cmd = f"su - -c {shlex.quote(cmd_str)}"
            use_pty = True
            pw = target.root_password or target.password
            if pw:
                stdin_payload = f"{pw}\n"

        preview = f"[{target.username}@{target.host}] {cmd_str}"
        started = time.perf_counter()
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            connect_kwargs: dict[str, Any] = {
                "hostname": target.host,
                "port": target.port,
                "username": target.username,
                "timeout": timeout_seconds,
                "allow_agent": False,
                "look_for_keys": bool(target.key_filename),
            }
            if target.key_filename:
                connect_kwargs["key_filename"] = target.key_filename
            if target.password:
                connect_kwargs["password"] = target.password

            client.connect(**connect_kwargs)
            if use_pty and stdin_payload is not None:
                chan = client.get_transport().open_session()
                chan.get_pty()
                chan.settimeout(timeout_seconds)
                chan.exec_command(remote_cmd)
                prompt_buf = b""
                deadline = time.monotonic() + min(5.0, timeout_seconds)
                while time.monotonic() < deadline:
                    if chan.recv_ready():
                        prompt_buf += chan.recv(1024)
                        if b"password" in prompt_buf.lower() or prompt_buf.rstrip().endswith(b":"):
                            break
                    elif chan.exit_status_ready():
                        break
                    else:
                        time.sleep(0.05)
                chan.sendall(stdin_payload.encode("utf-8"))
                out_chunks: list[bytes] = []
                err_chunks: list[bytes] = []
                end_deadline = time.monotonic() + timeout_seconds
                while time.monotonic() < end_deadline:
                    while chan.recv_ready():
                        out_chunks.append(chan.recv(4096))
                    while chan.recv_stderr_ready():
                        err_chunks.append(chan.recv_stderr(4096))
                    if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                        break
                    time.sleep(0.05)
                rc = chan.recv_exit_status() if chan.exit_status_ready() else 124
                out_text = b"".join(out_chunks).decode("utf-8", errors="replace").strip()
                err_text = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
                # Strip echoed/blank lines from PTY output if password prompt leaked.
                out_lines = [
                    line for line in out_text.splitlines()
                    if line.strip() and not line.strip().lower().startswith("password:")
                ]
                out_text = "\n".join(out_lines).strip()
            else:
                stdin, stdout, stderr = client.exec_command(
                    remote_cmd,
                    timeout=timeout_seconds,
                    get_pty=use_pty,
                )
                if stdin_payload is not None:
                    stdin.write(stdin_payload)
                    stdin.flush()

                rc = stdout.channel.recv_exit_status()
                out_text = stdout.read().decode("utf-8", errors="replace").strip()
                err_text = stderr.read().decode("utf-8", errors="replace").strip()
            elapsed = (time.perf_counter() - started) * 1000.0
            return CommandResult(
                success=rc == 0,
                returncode=rc,
                stdout=out_text,
                stderr=err_text,
                duration_ms=elapsed,
                mode=self.mode,
                command_preview=preview,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = (time.perf_counter() - started) * 1000.0
            return CommandResult(
                success=False,
                returncode=255,
                stderr=f"SSH execution failed on {target.host}: {type(exc).__name__}: {exc}",
                duration_ms=elapsed,
                mode=self.mode,
                command_preview=preview,
            )
        finally:
            client.close()

    async def run_command(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 15.0,
    ) -> CommandResult:
        return await asyncio.to_thread(
            self._run_sync,
            argv,
            timeout_seconds=timeout_seconds,
        )


def create_execution_adapter(
    mode: ExecutionMode | None = None,
    *,
    container_name: str | None = None,
) -> ExecutionAdapter:
    """Instantiate an ExecutionAdapter from explicit mode or ACTION_EXECUTION_MODE."""

    resolved = (
        mode or os.getenv("ACTION_EXECUTION_MODE", "dry_run")
    ).strip().lower()

    if resolved == "dry_run":
        return DryRunExecutionAdapter()
    if resolved == "docker":
        return DockerExecutionAdapter(container_name=container_name)
    if resolved == "local":
        return LocalExecutionAdapter()
    if resolved == "ssh":
        return SSHExecutionAdapter()
    raise ValueError(
        f"Unsupported ACTION_EXECUTION_MODE: {resolved!r}. "
        "Expected 'dry_run', 'docker', 'local', or 'ssh'."
    )
