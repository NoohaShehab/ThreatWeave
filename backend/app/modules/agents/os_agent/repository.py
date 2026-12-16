"""Read-only Linux OS telemetry repository.

The repository boundary is intentionally small so the in-memory mock can be
replaced with an Elasticsearch-backed implementation later without changing
the LangGraph agent or its tools.
"""

from __future__ import annotations

import os
import posixpath
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Iterable, Protocol

from app.modules.agents.os_agent.mock_logs import MOCK_OS_LOGS


OS_EVENT_FIELDS = (
    "event_id",
    "timestamp",
    "host",
    "source_ip",
    "dest_ip",
    "dest_port",
    "username",
    "uid",
    "euid",
    "session_id",
    "pid",
    "ppid",
    "process_name",
    "command_line",
    "target_path",
    "event_type",
    "raw_message",
)

AUTH_AND_ACCOUNT_EVENT_TYPES = frozenset(
    {
        "failed_password",
        "failed_publickey",
        "invalid_user",
        "accepted_password",
        "accepted_publickey",
        "session_opened",
        "session_closed",
        "account_created",
        "account_modified",
        "account_deleted",
        "password_changed",
    }
)

LOGIN_SUCCESS_EVENT_TYPES = frozenset(
    {
        "accepted_password",
        "accepted_publickey",
    }
)

POST_LOGIN_AND_PRIVESC_EVENT_TYPES = frozenset(
    {
        "session_opened",
        "session_closed",
        "sudo_command",
        "su_command",
        "privilege_change",
        "suid_exec",
        "sgid_exec",
        "process_start",
        "process_exec",
        "shell_spawn",
        "discovery_command",
        "credential_access",
        "file_write",
        "file_delete",
        "file_permission_change",
        "cron_persistence",
        "systemd_persistence",
        "authorized_keys_modified",
        "startup_persistence",
        "ld_preload_persistence",
        "account_created",
        "account_modified",
        "password_changed",
        "log_cleared",
        "log_tampering",
        "history_cleared",
        "auditd_disabled",
        "audit_rule_deleted",
        "outbound_ssh",
        "lateral_movement",
    }
)

PROCESS_LINEAGE_EVENT_TYPES = frozenset(
    {
        "process_start",
        "process_exec",
        "shell_spawn",
        "discovery_command",
        "suid_exec",
        "sgid_exec",
        "outbound_ssh",
        "lateral_movement",
    }
)

FILE_PERSISTENCE_EVASION_EVENT_TYPES = frozenset(
    {
        "file_access",
        "file_read",
        "file_write",
        "file_delete",
        "file_permission_change",
        "credential_access",
        "cron_persistence",
        "systemd_persistence",
        "authorized_keys_modified",
        "startup_persistence",
        "ld_preload_persistence",
        "log_cleared",
        "log_tampering",
        "history_cleared",
        "auditd_disabled",
        "audit_rule_deleted",
    }
)

DEFAULT_POST_LOGIN_WINDOW_MINUTES = 30
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 200
DEFAULT_QUERY_LOOKBACK_MINUTES = 30
DEFAULT_QUERY_LOOKAHEAD_MINUTES = 30

PRIVILEGE_ESCALATION_EVENT_TYPES = frozenset(
    {
        "sudo_command",
        "su_command",
        "privilege_change",
        "suid_exec",
        "sgid_exec",
    }
)

SERVICE_ACCOUNTS = frozenset(
    {
        "www-data",
        "apache",
        "nginx",
        "tomcat",
        "http",
    }
)

SERVICE_PROCESS_NAMES = frozenset(
    {
        "apache2",
        "httpd",
        "nginx",
        "php",
        "php-fpm",
        "tomcat",
        "java",
        "node",
        "python",
        "python3",
    }
)


def _parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid timestamp: {value!r}")

    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _try_parse_timestamp(value: object) -> datetime | None:
    try:
        return _parse_timestamp(value)
    except (TypeError, ValueError):
        return None


def _normalize_datetime(value: datetime | None) -> datetime | None:
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _resolve_time_bounds_and_limit(
    start_time: datetime | None,
    end_time: datetime | None,
    limit: int | None,
    default_limit: int,
) -> tuple[datetime | None, datetime | None, int]:
    norm_start = _normalize_datetime(start_time)
    norm_end = _normalize_datetime(end_time)

    if norm_start is not None and norm_end is not None and norm_start > norm_end:
        raise ValueError("start_time must be <= end_time")

    effective_limit = default_limit if limit is None else limit
    if effective_limit < 1:
        raise ValueError("limit must be >= 1")

    return norm_start, norm_end, min(effective_limit, MAX_QUERY_LIMIT)


def _canonical_ip(value: object) -> str | None:
    if value is None:
        return None

    text = str(value).strip()
    if not text:
        return None

    try:
        return str(ip_address(text))
    except ValueError:
        return text


def _process_basename(value: object) -> str:
    if not value:
        return ""

    return posixpath.basename(str(value).strip()).lower()


def _is_privilege_escalation_event(event: dict) -> bool:
    if event.get("event_type") in PRIVILEGE_ESCALATION_EVENT_TYPES:
        return True

    uid = event.get("uid")
    euid = event.get("euid")

    return euid == 0 and uid is not None and uid != 0


def _normalized_event(event: dict) -> dict:
    return {
        field: event.get(field)
        for field in OS_EVENT_FIELDS
    }


def _sorted_events(events: Iterable[dict]) -> list[dict]:
    fallback = datetime.min.replace(tzinfo=timezone.utc)

    return sorted(
        events,
        key=lambda event: (
            _try_parse_timestamp(event.get("timestamp")) or fallback
        ),
    )


def _matches_username(event: dict, username: str | None) -> bool:
    if username is None:
        return True

    return (event.get("username") or "").lower() == username.lower()


def _service_descendant_pids(events: list[dict]) -> set[object]:
    """Return process IDs created by, or descending from, a web service."""

    service_pids: set[object] = {
        event["pid"]
        for event in events
        if event.get("pid") is not None
        and event.get("pid") not in (0, 1)
        and _process_basename(event.get("process_name"))
        in SERVICE_PROCESS_NAMES
    }

    changed = True

    while changed:
        changed = False

        for event in events:
            pid = event.get("pid")

            if pid is None or pid in (0, 1) or pid in service_pids:
                continue

            if event.get("ppid") in service_pids:
                service_pids.add(pid)
                changed = True

    return service_pids


def _service_spawned_privesc_events(
    events: list[dict],
    *,
    username: str,
    session_id: str | None,
) -> list[dict]:
    """Return privilege escalation performed by a web service context.

    Web-to-OS exploitation often produces ``sudo``/``su``/SUID activity
    without any SSH authentication anchor on the host. This fallback keeps
    that evidence visible while still requiring the event to belong to the
    requested account and a service account or service process tree.
    """

    service_pids = _service_descendant_pids(events)

    selected = []

    for event in events:
        if not _is_privilege_escalation_event(event):
            continue

        if not _matches_username(event, username):
            continue

        if (
            session_id is not None
            and event["session_id"] != session_id
        ):
            continue

        account = str(event.get("username") or "").lower()

        service_spawned = (
            event.get("pid") in service_pids
            or event.get("ppid") in service_pids
        )

        if account in SERVICE_ACCOUNTS or service_spawned:
            selected.append(event)

    return _sorted_events(selected)


def correlate_post_login_events(
    events: list[dict],
    *,
    username: str,
    session_id: str | None,
    window_minutes: int,
    effective_limit: int,
) -> list[dict]:
    """Correlate post-login activity for ``username`` within a window.

    Shared by the mock and Elasticsearch repositories so both apply the same
    anchor/session/PID correlation and service-spawned privilege escalation
    fallback. ``events`` must already be normalized OS events.
    """

    if not username:
        return []

    if window_minutes < 1:
        raise ValueError("window_minutes must be >= 1")

    anchors = [
        event
        for event in events
        if event["event_type"] in LOGIN_SUCCESS_EVENT_TYPES
        and _matches_username(event, username)
        and (
            session_id is None
            or event.get("session_id") == session_id
        )
    ]

    if not anchors:
        return _service_spawned_privesc_events(
            events,
            username=username,
            session_id=session_id,
        )[:effective_limit]

    selected: dict[str, dict] = {}

    for anchor in anchors:
        window_start = _try_parse_timestamp(anchor.get("timestamp"))
        if window_start is None:
            continue

        window_end = window_start + timedelta(minutes=window_minutes)
        anchor_session = anchor.get("session_id")
        anchor_source_ip = _canonical_ip(anchor.get("source_ip"))

        window_candidates = [
            event
            for event in events
            if event["event_type"] in POST_LOGIN_AND_PRIVESC_EVENT_TYPES
            and (
                (event_time := _try_parse_timestamp(event.get("timestamp")))
                is not None
            )
            and window_start <= event_time <= window_end
        ]

        anchor_matched: dict[str, dict] = {}

        for event in window_candidates:
            event_source_ip = _canonical_ip(event.get("source_ip"))
            if (
                anchor_source_ip is not None
                and event_source_ip is not None
                and event_source_ip != anchor_source_ip
            ):
                continue

            event_session = event.get("session_id")

            if session_id is not None:
                matched = event_session == session_id
            else:
                matched = (
                    (
                        anchor_session is not None
                        and event_session == anchor_session
                    )
                    or _matches_username(event, anchor["username"])
                )

            if matched:
                anchor_matched[event["event_id"]] = event

        session_pids: set[object] = {
            event["pid"]
            for event in anchor_matched.values()
            if event.get("pid") is not None and event.get("pid") not in (0, 1)
        }
        if (
            anchor.get("pid") is not None
            and anchor.get("pid") not in (0, 1)
        ):
            session_pids.add(anchor["pid"])

        changed = True
        while changed:
            changed = False
            for event in window_candidates:
                if event["event_id"] in anchor_matched:
                    continue

                if event.get("ppid") not in session_pids:
                    continue

                event_session = event.get("session_id")
                if (
                    session_id is not None
                    and event_session is not None
                    and event_session != session_id
                ):
                    continue

                anchor_matched[event["event_id"]] = event
                pid = event.get("pid")
                if pid is not None and pid not in (0, 1):
                    session_pids.add(pid)
                changed = True

        selected.update(anchor_matched)

    return _sorted_events(selected.values())[:effective_limit]


class OSLogRepository(Protocol):
    """Contract for Linux OS telemetry data access."""

    def get_auth_and_account_events(
        self,
        username: str | None = None,
        source_ip: str | None = None,
        host: str | None = None,
        dest_ip: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        ...

    def get_post_login_and_privesc_events(
        self,
        username: str,
        host: str | None = None,
        session_id: str | None = None,
        window_minutes: int | None = None,
        dest_ip: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        ...

    def get_process_lineage_events(
        self,
        host: str | None = None,
        username: str | None = None,
        session_id: str | None = None,
        dest_ip: str | None = None,
        pid: int | None = None,
        ppid: int | None = None,
        process_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        ...

    def get_file_persistence_and_evasion_events(
        self,
        host: str | None = None,
        username: str | None = None,
        dest_ip: str | None = None,
        target_path: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        ...


class MockOSLogRepository:
    """Read-only repository backed by the in-memory mock telemetry."""

    def __init__(
        self,
        logs: list[dict] | None = None,
        *,
        post_login_window_minutes: int | None = None,
        default_limit: int | None = None,
    ):
        self._logs = list(logs) if logs is not None else list(MOCK_OS_LOGS)

        if post_login_window_minutes is None:
            post_login_window_minutes = int(
                os.getenv(
                    "OS_POST_LOGIN_WINDOW_MINUTES",
                    str(DEFAULT_POST_LOGIN_WINDOW_MINUTES),
                )
            )

        if post_login_window_minutes < 1:
            raise ValueError(
                "OS_POST_LOGIN_WINDOW_MINUTES must be >= 1"
            )

        if default_limit is None:
            default_limit = int(
                os.getenv(
                    "OS_QUERY_RESULT_LIMIT",
                    str(DEFAULT_QUERY_LIMIT),
                )
            )

        if default_limit < 1:
            raise ValueError(
                "OS_QUERY_RESULT_LIMIT must be >= 1"
            )

        self._post_login_window_minutes = post_login_window_minutes
        self._default_limit = min(default_limit, MAX_QUERY_LIMIT)

    def _hosts_for_dest_ip(self, dest_ip: str) -> set[str]:
        normalized = _canonical_ip(dest_ip)

        return {
            str(raw_event["host"])
            for raw_event in self._logs
            if raw_event.get("host")
            and (
                _canonical_ip(raw_event.get("dest_ip")) == normalized
                or raw_event.get("host") == dest_ip
            )
        }

    def _select(
        self,
        *,
        event_types: frozenset[str] | None = None,
        host: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        session_id: str | None = None,
        dest_ip: str | None = None,
        pid: int | None = None,
        ppid: int | None = None,
        process_name: str | None = None,
        target_path: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
        apply_limit: bool = True,
    ) -> list[dict]:
        norm_start, norm_end, effective_limit = _resolve_time_bounds_and_limit(
            start_time,
            end_time,
            limit,
            self._default_limit,
        )

        events = []
        canonical_source = _canonical_ip(source_ip)
        canonical_dest = _canonical_ip(dest_ip)
        resolved_hosts = (
            self._hosts_for_dest_ip(dest_ip)
            if host is None and dest_ip is not None
            else set()
        )
        requested_proc = (
            _process_basename(process_name)
            if process_name is not None
            else None
        )
        path_needle = (
            target_path.strip().lower()
            if target_path is not None and target_path.strip()
            else None
        )

        for raw_event in self._logs:
            event = _normalized_event(raw_event)

            if event_types is not None and (
                event["event_type"] not in event_types
            ):
                continue

            if host is not None and event["host"] != host:
                continue

            if host is None and dest_ip is not None:
                matches_dest = (
                    _canonical_ip(event.get("dest_ip")) == canonical_dest
                    or (
                        bool(resolved_hosts)
                        and event.get("host") in resolved_hosts
                    )
                )
                if not matches_dest:
                    continue

            if not _matches_username(event, username):
                continue

            if source_ip is not None and (
                _canonical_ip(event.get("source_ip")) != canonical_source
            ):
                continue

            if session_id is not None and (
                event["session_id"] != session_id
            ):
                continue

            if pid is not None and event.get("pid") != pid:
                continue

            if ppid is not None and event.get("ppid") != ppid:
                continue

            if requested_proc is not None and (
                _process_basename(event.get("process_name")) != requested_proc
            ):
                continue

            if path_needle is not None:
                event_path = str(event.get("target_path") or "").lower()
                if path_needle not in event_path:
                    continue

            if norm_start is not None or norm_end is not None:
                event_time = _try_parse_timestamp(event.get("timestamp"))
                if event_time is None:
                    continue
                if norm_start is not None and event_time < norm_start:
                    continue
                if norm_end is not None and event_time > norm_end:
                    continue

            events.append(event)

        sorted_events = _sorted_events(events)
        if apply_limit:
            return sorted_events[:effective_limit]

        return sorted_events

    def get_auth_and_account_events(
        self,
        username: str | None = None,
        source_ip: str | None = None,
        host: str | None = None,
        dest_ip: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        if source_ip is not None:
            ip_address(source_ip)

        return self._select(
            event_types=AUTH_AND_ACCOUNT_EVENT_TYPES,
            host=host,
            username=username,
            source_ip=source_ip,
            dest_ip=dest_ip,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
        )

    def get_post_login_and_privesc_events(
        self,
        username: str,
        host: str | None = None,
        session_id: str | None = None,
        window_minutes: int | None = None,
        dest_ip: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        """Return post-login activity for ``username``.

        Correlation deliberately does NOT filter on ``source_ip``: host
        telemetry (pam, sudo, auditd) usually has no client address, so
        filtering by the SSH client IP silently drops the compromise.

        When ``session_id`` is explicitly passed, anchors and follow-on
        events are restricted strictly to that session and its ``pid``/
        ``ppid`` process tree (including ``root``-owned child events).
        """

        _, _, effective_limit = _resolve_time_bounds_and_limit(
            start_time,
            end_time,
            limit,
            self._default_limit,
        )

        if not username:
            return []

        window = (
            window_minutes
            if window_minutes is not None
            else self._post_login_window_minutes
        )

        if window < 1:
            raise ValueError("window_minutes must be >= 1")

        events = self._select(
            host=host,
            dest_ip=dest_ip,
            start_time=start_time,
            end_time=end_time,
            apply_limit=False,
        )

        return correlate_post_login_events(
            events,
            username=username,
            session_id=session_id,
            window_minutes=window,
            effective_limit=effective_limit,
        )

    def get_process_lineage_events(
        self,
        host: str | None = None,
        username: str | None = None,
        session_id: str | None = None,
        dest_ip: str | None = None,
        pid: int | None = None,
        ppid: int | None = None,
        process_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        return self._select(
            event_types=PROCESS_LINEAGE_EVENT_TYPES,
            host=host,
            username=username,
            session_id=session_id,
            dest_ip=dest_ip,
            pid=pid,
            ppid=ppid,
            process_name=process_name,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
        )

    def get_file_persistence_and_evasion_events(
        self,
        host: str | None = None,
        username: str | None = None,
        dest_ip: str | None = None,
        target_path: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        return self._select(
            event_types=FILE_PERSISTENCE_EVASION_EVENT_TYPES,
            host=host,
            username=username,
            dest_ip=dest_ip,
            target_path=target_path,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
        )
