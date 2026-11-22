"""LangChain tools used by the Authentication Agent."""

from __future__ import annotations

from ipaddress import ip_address

from langchain_core.tools import BaseTool, tool

from app.modules.agents.authentication.repository import (
    AuthLogRepository,
    MockAuthLogRepository,
)


def _validate_source_ip(
    source_ip: str,
    allowed_source_ip: str | None,
) -> None:
    ip_address(source_ip)

    if allowed_source_ip is not None and source_ip != allowed_source_ip:
        raise ValueError(
            "Requested source IP is outside the alert scope"
        )


def build_auth_tools(
    repository: AuthLogRepository,
    allowed_source_ip: str | None = None,
) -> list[BaseTool]:
    """Build read-only tools bound to a log repository.

    ``allowed_source_ip`` optionally restricts tool calls to the alert's
    source address so the model cannot query arbitrary hosts.
    """

    @tool
    def get_auth_events_by_ip(source_ip: str) -> list[dict]:
        """Return SSH authentication events for the given source IP."""
        _validate_source_ip(source_ip, allowed_source_ip)

        return repository.get_auth_events_by_ip(source_ip)

    @tool
    def check_post_login_activity(source_ip: str) -> list[dict]:
        """Return sudo/session activity after a successful login."""
        _validate_source_ip(source_ip, allowed_source_ip)

        return repository.get_post_login_activity(source_ip)

    return [
        get_auth_events_by_ip,
        check_post_login_activity,
    ]


_DEFAULT_REPOSITORY = MockAuthLogRepository()

DEFAULT_AUTH_TOOLS = build_auth_tools(_DEFAULT_REPOSITORY)

get_auth_events_by_ip = DEFAULT_AUTH_TOOLS[0]
check_post_login_activity = DEFAULT_AUTH_TOOLS[1]
