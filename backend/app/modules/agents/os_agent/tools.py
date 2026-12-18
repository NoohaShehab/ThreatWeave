"""LangChain tools used by the Linux OS Agent."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from langchain_core.tools import BaseTool, tool

from app.modules.agents.os_agent.repository import (
    DEFAULT_QUERY_LOOKAHEAD_MINUTES,
    DEFAULT_QUERY_LOOKBACK_MINUTES,
    OSLogRepository,
    _normalize_datetime,
)
from app.schemas.alerts import AlertSchema


@dataclass(frozen=True)
class AlertScope:
    """Host and source scope derived from the alert being investigated."""

    source_ip: str | None = None
    hosts: tuple[str, ...] = ()
    default_host: str | None = None
    dest_ip: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    deny_all: bool = False

    def validate_source_ip(self, source_ip: str) -> None:
        if self.deny_all:
            raise ValueError(
                "Alert has no target scope; all host queries are denied"
            )

        normalized = str(ip_address(source_ip))
        allowed_ips = {
            str(ip_address(ip))
            for ip in (self.source_ip, self.dest_ip)
            if ip is not None
        }

        if allowed_ips and normalized not in allowed_ips:
            raise ValueError(
                "Requested source IP is outside the alert scope"
            )

    def validate_host(self, host: str) -> None:
        if self.deny_all:
            raise ValueError(
                "Requested host is outside the alert scope"
            )

        if self.hosts and host not in self.hosts:
            raise ValueError(
                "Requested host is outside the alert scope"
            )


def _query_window_bounds(
    alert_timestamp: datetime,
) -> tuple[datetime, datetime]:
    lookback = int(
        os.getenv(
            "OS_QUERY_LOOKBACK_MINUTES",
            str(DEFAULT_QUERY_LOOKBACK_MINUTES),
        )
    )
    lookahead = int(
        os.getenv(
            "OS_QUERY_LOOKAHEAD_MINUTES",
            str(DEFAULT_QUERY_LOOKAHEAD_MINUTES),
        )
    )

    if lookback < 1:
        raise ValueError("OS_QUERY_LOOKBACK_MINUTES must be >= 1")
    if lookahead < 0:
        raise ValueError("OS_QUERY_LOOKAHEAD_MINUTES must be >= 0")

    alert_ts = _normalize_datetime(alert_timestamp)
    assert alert_ts is not None
    return (
        alert_ts - timedelta(minutes=lookback),
        alert_ts + timedelta(minutes=lookahead),
    )


def scope_from_alert(alert: AlertSchema) -> AlertScope:
    """Build the investigation scope from alert target metadata."""

    asset = (
        alert.target.asset.strip()
        if isinstance(alert.target.asset, str) and alert.target.asset.strip()
        else None
    )
    target_ip = (
        str(ip_address(str(alert.target.ip)))
        if alert.target.ip is not None
        else None
    )

    hosts = tuple(
        dict.fromkeys(
            candidate
            for candidate in (asset, target_ip)
            if candidate
        )
    )

    source_ip = str(ip_address(str(alert.source.ip)))
    start_time, end_time = _query_window_bounds(alert.timestamp)

    if not hosts:
        return AlertScope(
            source_ip=source_ip,
            hosts=(),
            default_host=None,
            dest_ip=None,
            start_time=start_time,
            end_time=end_time,
            deny_all=True,
        )

    return AlertScope(
        source_ip=source_ip,
        hosts=hosts,
        default_host=asset,
        dest_ip=target_ip,
        start_time=start_time,
        end_time=end_time,
        deny_all=False,
    )


def _compact_events(events: list[dict]) -> list[dict]:
    """Drop ``None`` fields before tool output is serialized for the model.

    The full normalized schema is preserved in ``InvestigationResultSchema``
    evidence, but the LLM only needs keys that carry data. Stripping nulls
    more than halves prompt tokens on large result sets.
    """

    return [
        {
            key: value
            for key, value in event.items()
            if value is not None
        }
        for event in events
    ]


def build_os_tools(
    repository: OSLogRepository,
    scope: AlertScope | None = None,
) -> list[BaseTool]:
    """Build read-only OS telemetry tools bound to a repository.

    The optional ``scope`` restricts queries to the alert's host and source
    address so the model cannot investigate arbitrary hosts. When a host is
    omitted, host-scoped tools default to the alert's primary host, which
    keeps correlated host telemetry (pam, sudo, auditd) in view even though
    it has no client source address.
    """

    alert_scope = scope or AlertScope()

    def _resolve_target_filter(
        requested_host: str | None = None,
    ) -> tuple[str | None, str | None]:
        if alert_scope.deny_all:
            raise ValueError(
                "Alert has no target scope; all host queries are denied"
            )

        if requested_host is not None:
            alert_scope.validate_host(requested_host)

            if (
                alert_scope.dest_ip is not None
                and requested_host == alert_scope.dest_ip
            ):
                return alert_scope.default_host, alert_scope.dest_ip

            return requested_host, None

        if alert_scope.default_host is not None:
            return alert_scope.default_host, None

        if alert_scope.dest_ip is not None:
            return None, alert_scope.dest_ip

        return None, None

    @tool
    def get_auth_and_account_events(
        username: str | None = None,
        source_ip: str | None = None,
        host: str | None = None,
    ) -> list[dict]:
        """Return SSH/PAM authentication and local account events.

        Use this first for login alerts. Filter by ``source_ip`` to inspect
        failed or accepted logins from the alert source. If an IP-scoped
        query returns nothing, retry with only ``username`` or ``host``
        because some pam/session records do not carry a client address.
        Event types include failed_password, failed_publickey,
        accepted_password, accepted_publickey, session_opened,
        session_closed, and account_* changes.
        """

        if alert_scope.deny_all:
            raise ValueError(
                "Alert has no target scope; all host queries are denied"
            )

        if source_ip is not None:
            alert_scope.validate_source_ip(source_ip)

        target_host, target_dest_ip = _resolve_target_filter(host)

        return _compact_events(
            repository.get_auth_and_account_events(
                username=username,
                source_ip=source_ip,
                host=target_host,
                dest_ip=target_dest_ip,
                start_time=alert_scope.start_time,
                end_time=alert_scope.end_time,
                limit=None,
            )
        )

    @tool
    def get_post_login_and_privesc_events(
        username: str,
        session_id: str | None = None,
    ) -> list[dict]:
        """Return activity that follows a successful login for ``username``.

        Call this after seeing accepted_password or accepted_publickey. It
        correlates by username and session ID inside a bounded time window
        and does NOT require a source IP, so local sudo, su, session, and
        privileged process events are still returned. Use it to answer
        whether a successful login was followed by privilege escalation.
        """

        target_host, target_dest_ip = _resolve_target_filter()

        return _compact_events(
            repository.get_post_login_and_privesc_events(
                username=username,
                host=target_host,
                session_id=session_id,
                dest_ip=target_dest_ip,
                start_time=alert_scope.start_time,
                end_time=alert_scope.end_time,
                limit=None,
            )
        )

    @tool
    def get_process_lineage_events(
        username: str | None = None,
        session_id: str | None = None,
        pid: int | None = None,
        ppid: int | None = None,
        process_name: str | None = None,
    ) -> list[dict]:
        """Return process execution and parent/child lineage events.

        Filter optionally by ``username``, ``session_id``, ``pid``, ``ppid``,
        or ``process_name`` (basename). Primary tool for shell_spawn,
        process_start, process_exec, and web-RCE child processes.
        """

        target_host, target_dest_ip = _resolve_target_filter()

        return _compact_events(
            repository.get_process_lineage_events(
                host=target_host,
                username=username,
                session_id=session_id,
                dest_ip=target_dest_ip,
                pid=pid,
                ppid=ppid,
                process_name=process_name,
                start_time=alert_scope.start_time,
                end_time=alert_scope.end_time,
                limit=None,
            )
        )

    @tool
    def get_file_persistence_and_evasion_events(
        username: str | None = None,
        target_path: str | None = None,
    ) -> list[dict]:
        """Return file, persistence, and defense-evasion events.

        Filter optionally by ``username`` or ``target_path`` (prefix or
        substring) to inspect credential access, file writes/deletes,
        cron/systemd/authorized_keys persistence, and log tampering.
        """

        target_host, target_dest_ip = _resolve_target_filter()

        return _compact_events(
            repository.get_file_persistence_and_evasion_events(
                host=target_host,
                username=username,
                dest_ip=target_dest_ip,
                target_path=target_path,
                start_time=alert_scope.start_time,
                end_time=alert_scope.end_time,
                limit=None,
            )
        )

    return [
        get_auth_and_account_events,
        get_post_login_and_privesc_events,
        get_process_lineage_events,
        get_file_persistence_and_evasion_events,
    ]
