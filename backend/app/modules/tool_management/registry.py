"""Central tool registry for SOC response tools."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from app.modules.tool_management.adapters import ExecutionAdapter
from app.modules.tool_management.tools import (
    ToolExecutionOutput,
    block_ip,
    collect_telemetry,
    create_monitor_watch,
    disable_account,
    enable_account,
    isolate_host,
    kill_process,
    manage_firewall_rule,
    restricted_shell,
    unblock_ip,
    unisolate_host,
)


ToolHandler = Callable[..., Awaitable[ToolExecutionOutput]]


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and callable handler for one registered SOC response tool."""

    name: str
    description: str
    supports_rollback: bool
    handler: ToolHandler


class ToolRegistry:
    """Registry exposing validated SOC response tools to the Response Agent."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise KeyError(f"Unknown response tool: {name!r}")
        return self._tools[name]

    def list_specs(self) -> list[ToolSpec]:
        return list(self._tools.values())

    async def invoke(
        self,
        name: str,
        adapter: ExecutionAdapter,
        **kwargs: Any,
    ) -> ToolExecutionOutput:
        spec = self.get(name)
        return await spec.handler(adapter, **kwargs)


def build_default_tool_registry() -> ToolRegistry:
    """Create a ToolRegistry populated with the core SOC response tools."""

    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="block_ip",
            description="Block a malicious source/destination IP using iptables and verify.",
            supports_rollback=True,
            handler=block_ip,
        )
    )
    registry.register(
        ToolSpec(
            name="unblock_ip",
            description="Remove an iptables DROP rule for a previously blocked IP.",
            supports_rollback=False,
            handler=unblock_ip,
        )
    )
    registry.register(
        ToolSpec(
            name="manage_firewall_rule",
            description="Add and verify a port/protocol-scoped iptables rule.",
            supports_rollback=True,
            handler=manage_firewall_rule,
        )
    )
    registry.register(
        ToolSpec(
            name="collect_telemetry",
            description="Collect bounded read-only host telemetry (processes, network, auth).",
            supports_rollback=False,
            handler=collect_telemetry,
        )
    )
    registry.register(
        ToolSpec(
            name="create_monitor_watch",
            description="Activate baseline monitoring watch for a host, account, or IP.",
            supports_rollback=False,
            handler=create_monitor_watch,
        )
    )
    registry.register(
        ToolSpec(
            name="restricted_shell",
            description="Execute an allowlisted diagnostic/firewall argv command safely.",
            supports_rollback=False,
            handler=restricted_shell,
        )
    )
    registry.register(
        ToolSpec(
            name="kill_process",
            description="Inspect a process by PID (>=2) and terminate it with SIGTERM or SIGKILL.",
            supports_rollback=False,
            handler=kill_process,
        )
    )
    registry.register(
        ToolSpec(
            name="disable_account",
            description="Lock a compromised local user account via usermod -L.",
            supports_rollback=True,
            handler=disable_account,
        )
    )
    registry.register(
        ToolSpec(
            name="enable_account",
            description="Unlock a previously disabled local user account via usermod -U.",
            supports_rollback=False,
            handler=enable_account,
        )
    )
    registry.register(
        ToolSpec(
            name="isolate_host",
            description="Isolate a host by dropping new inbound traffic while keeping SSH port 22.",
            supports_rollback=True,
            handler=isolate_host,
        )
    )
    registry.register(
        ToolSpec(
            name="unisolate_host",
            description="Remove host isolation DROP rule from INPUT chain.",
            supports_rollback=False,
            handler=unisolate_host,
        )
    )
    return registry
