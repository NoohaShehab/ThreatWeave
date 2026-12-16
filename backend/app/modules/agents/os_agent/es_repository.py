"""Elasticsearch-backed Linux OS telemetry repository for the OS Agent.

This module keeps the read-only ``OSLogRepository`` contract implemented by
``repository.MockOSLogRepository`` while sourcing evidence from the live
Elasticsearch log store through the shared ``ElasticsearchClient``.
"""

from __future__ import annotations

import html
import os
import posixpath
import re
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)
from app.modules.agents.os_agent.repository import (
    AUTH_AND_ACCOUNT_EVENT_TYPES,
    DEFAULT_POST_LOGIN_WINDOW_MINUTES,
    DEFAULT_QUERY_LIMIT,
    FILE_PERSISTENCE_EVASION_EVENT_TYPES,
    MAX_QUERY_LIMIT,
    OS_EVENT_FIELDS,
    PROCESS_LINEAGE_EVENT_TYPES,
    _canonical_ip,
    _matches_username,
    _process_basename,
    _resolve_time_bounds_and_limit,
    _sorted_events,
    correlate_post_login_events,
)


PROJECT_ROOT = Path(__file__).resolve().parents[5]
BACKEND_ROOT = Path(__file__).resolve().parents[4]

load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BACKEND_ROOT / ".env")


DEFAULT_OS_INDICES = ("logs-debian-default", "logs-webserver-default")

ES_OS_SOURCE_FIELDS = [
    "@timestamp",
    "host.name",
    "host.hostname",
    "host.ip",
    "source.ip",
    "destination.ip",
    "destination.port",
    "user.name",
    "user.id",
    "user.effective.id",
    "process.pid",
    "process.parent.pid",
    "process.name",
    "process.parent.name",
    "process.executable",
    "process.command_line",
    "file.path",
    "file.name",
    "file.directory",
    "event.dataset",
    "event.module",
    "event.category",
    "event.action",
    "event.code",
    "event.outcome",
    "log_source",
    "log.file.path",
    "log.syslog.appname",
    "journald.process.name",
    "systemd.unit",
    "auditd.log",
    "sysmon",
    "message",
]

# Exclude network/web telemetry that is never Linux OS evidence. ``log_source``
# is mapped as text, so it must never be queried as ``log_source.keyword``.
# Routine auditd heartbeats are also dropped up front so they cannot starve the
# bounded result window with non-evidence.
AUDITD_NOISE_RECORD_TYPES = ["CRED_DISP", "CRED_ACQ", "USER_ACCT"]

NON_OS_TELEMETRY_FILTERS = [
    {"match": {"log_source": "apache_access"}},
    {"match": {"log_source": "modsecurity"}},
    {"match": {"log_source": "zeek"}},
    {"prefix": {"event.dataset": "zeek."}},
    {"terms": {"auditd.log.record_type": list(AUDITD_NOISE_RECORD_TYPES)}},
]

# Narrow authentication queries to SSH/journald and auditd account records so
# Elasticsearch returns evidence instead of unrelated OS telemetry.
AUTH_TELEMETRY_FILTERS = [
    {
        "bool": {
            "should": [
                {"match": {"log_source": "ssh"}},
                {"term": {"event.category": "authentication"}},
                {"term": {"systemd.unit": "ssh.service"}},
                {
                    "terms": {
                        "auditd.log.record_type": [
                            "USER_AUTH",
                            "USER_LOGIN",
                            "USER_START",
                            "USER_END",
                            "ADD_USER",
                            "DEL_USER",
                            "USER_MGMT",
                            "USER_CHAUTHTOK",
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }
]

FETCH_SIZE = 1_000

_SHELLS = frozenset(
    {"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish"}
)

_DISCOVERY_COMMANDS = frozenset(
    {
        "id",
        "whoami",
        "uname",
        "hostname",
        "ps",
        "netstat",
        "ss",
        "ip",
        "ifconfig",
        "arp",
        "route",
        "w",
        "who",
        "users",
        "last",
        "lastlog",
        "env",
        "printenv",
        "lsof",
        "nmap",
        "lsblk",
        "systemctl",
    }
)

_SUID_EXEC_NAMES = frozenset(
    {
        "passwd",
        "chsh",
        "chfn",
        "newgrp",
        "gpasswd",
        "mount",
        "umount",
    }
)

_AUDIT_TAIL_RE = re.compile(
    r'(UID|AUID|SYSCALL)="?([^"\s]+)"?'
)

_SYSMON_DATA_RE = re.compile(
    r'<Data\s+Name="([^"]+)"\s*>(.*?)</Data>',
    re.DOTALL | re.IGNORECASE,
)

_SYSMON_EVENT_ID_RE = re.compile(
    r"<EventID[^>]*>(\d+)</EventID>",
    re.DOTALL | re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Source access helpers (nested dicts and flattened dotted keys)
# ---------------------------------------------------------------------------


def _source_value(source: dict[str, Any], path: str) -> Any:
    """Return a dotted field, supporting nested and flattened ``_source``."""

    if path in source:
        return source[path]

    current: Any = source

    for part in path.split("."):
        if not isinstance(current, dict):
            return None

        current = current.get(part)

        if current is None:
            return None

    return current


def _dict_section(source: dict[str, Any], section: str) -> dict[str, Any]:
    """Return a nested object section, supporting flattened ``section.*`` keys."""

    direct = source.get(section)

    if isinstance(direct, dict):
        return dict(direct)

    nested = _source_value(source, section)

    if isinstance(nested, dict):
        return dict(nested)

    prefix = f"{section}."

    return {
        key[len(prefix):]: value
        for key, value in source.items()
        if key.startswith(prefix)
    }


def _first_scalar(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None

    return value


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        return int(value)

    text = str(value).strip()

    if not text or text.lower() in {"unset", "none", "null", "-"}:
        return None

    try:
        return int(text, 10)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def _session_value(value: Any) -> str | None:
    if value is None:
        return None

    text = str(value).strip()

    if not text or text.lower() == "unset" or text == "4294967295":
        return None

    return text


def _basename(value: Any) -> str | None:
    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    return posixpath.basename(text)


def _abs_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None

    return posixpath.normpath(value.strip())


# ---------------------------------------------------------------------------
# Deterministic event classification
# ---------------------------------------------------------------------------


def _classify_process(
    process_name: str | None,
    command_line: str | None,
) -> str:
    name = (process_name or "").lower()
    command = (command_line or "").lower()
    first_token = _basename(command.split()[0]) if command.split() else None

    if name in _SHELLS or first_token in _SHELLS:
        return "shell_spawn"

    if "/etc/shadow" in command or "/etc/gshadow" in command:
        return "credential_access"

    if (
        name in _DISCOVERY_COMMANDS
        or first_token in _DISCOVERY_COMMANDS
        or "/etc/passwd" in command
    ):
        return "discovery_command"

    if (
        name in {"ssh", "scp", "sftp"}
        or command.startswith(("ssh ", "scp ", "sftp "))
    ):
        return "outbound_ssh"

    return "process_exec"


def _classify_path(
    target_path: str | None,
    op: str,
    message: str | None,
    *,
    read: bool | None = None,
) -> str | None:
    path = _abs_path(target_path)

    if path is None:
        return None

    lower = path.lower()
    name = posixpath.basename(lower)
    op_lower = (op or "").strip().lower()
    message_lower = (message or "").lower()

    deletes = "delete" in op_lower or op_lower in {"unlink", "remove"}
    writes = (
        op_lower in {"write", "create", "rename", "truncate", "append", "setattr"}
        or "create" in op_lower
        or "write" in op_lower
    )
    reads = (
        op_lower in {"read", "open", "openat", "access"}
        or read is True
    )

    if name in {"authorized_keys", "authorized_keys2"} and (writes or not op_lower):
        return "authorized_keys_modified"

    if name == "ld.so.preload" and (writes or not op_lower):
        return "ld_preload_persistence"

    if lower.startswith(("/etc/cron", "/var/spool/cron")) or name in {
        "crontab",
        "anacrontab",
    }:
        if writes or not op_lower:
            return "cron_persistence"

    if (
        "/systemd/" in lower
        and lower.endswith((".service", ".timer", ".socket", ".target"))
        and (writes or not op_lower)
    ):
        return "systemd_persistence"

    if lower in {"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"} and (
        writes or deletes
    ):
        return "log_cleared"

    if lower.startswith("/var/log/") and (writes or deletes):
        return "log_tampering"

    if name.endswith((".bash_history", ".zsh_history", ".history")) and (
        writes or deletes
    ):
        return "history_cleared"

    if (
        name in {"shadow", "gshadow"}
        or lower in {"/etc/sudoers"}
        or "/.ssh/" in lower
        or lower.endswith(("id_rsa", "id_ed25519", "id_ecdsa"))
    ) and (reads or not op_lower):
        return "credential_access"

    if op_lower in {"chmod", "chown", "fchmod", "fchown", "setattr"}:
        return "file_permission_change"

    if (
        "history" in message_lower
        and ("rm " in message_lower or "truncate" in message_lower)
        and name.endswith("history")
    ):
        return "history_cleared"

    if deletes:
        return "file_delete"

    if reads:
        return "file_read"

    if writes:
        return "file_write"

    return None


def _classify_ssh(
    message: str | None,
    event_action: str | None,
    event_outcome: str | None,
) -> str | None:
    text = (message or "").lower()

    if "failed password" in text:
        if "invalid user" in text:
            return "invalid_user"
        return "failed_password"

    if "failed publickey" in text:
        if "invalid user" in text:
            return "invalid_user"
        return "failed_publickey"

    if "accepted password" in text:
        return "accepted_password"

    if "accepted publickey" in text:
        return "accepted_publickey"

    if "invalid user" in text:
        return "invalid_user"

    if "session opened" in text:
        return "session_opened"

    if "session closed" in text or "disconnected from user" in text:
        return "session_closed"

    if "authentication failure" in text:
        return "failed_password"

    if (event_action or "").lower() == "ssh_login":
        if (event_outcome or "").lower() == "success":
            return "accepted_password"
        if (event_outcome or "").lower() == "failure":
            return "failed_password"

    return None


def _classify_auditd(
    audit: dict[str, Any],
    *,
    message: str | None,
    process_name: str | None,
    command_line: str | None,
    target_path: str | None,
    uid: int | None,
    euid: int | None,
) -> str | None:
    record = str(audit.get("record_type") or "").strip().upper()
    result = str(audit.get("result") or "").strip().lower()
    op = str(audit.get("op") or "").strip().lower()

    if not op:
        nametype = str(audit.get("nametype") or "").strip().lower()
        op = {
            "create": "write",
            "delete": "delete",
            "normal": "read",
        }.get(nametype, "")

    # Routine cron heartbeats must never be classified as persistence.
    if record in {"CRED_DISP", "CRED_ACQ"}:
        return None

    if record == "USER_END":
        return "session_closed"

    if record == "USER_START":
        return "session_opened"

    if record == "USER_LOGIN":
        return "failed_password" if result == "failed" else "accepted_password"

    if record == "USER_AUTH":
        if result == "failed":
            return "failed_password"
        return "accepted_password"

    if record == "USER_ACCT":
        return None

    if record == "ADD_USER":
        return "account_created"

    if record == "DEL_USER":
        return "account_deleted"

    if record in {
        "USER_MGMT",
        "GRP_MGMT",
        "ROLE_MODIFY",
        "USER_ROLE_CHANGE",
    }:
        return "account_modified"

    if record == "USER_CHAUTHTOK":
        return "password_changed"

    if record == "CONFIG_CHANGE":
        text = (message or "").lower()
        if "audit_enabled=0" in text or "auditctl -e 0" in text:
            return "auditd_disabled"
        return None

    if record == "USER_CMD":
        text = " ".join(
            str(value or "")
            for value in (
                command_line,
                process_name,
                audit.get("comm"),
                audit.get("exe"),
            )
        ).lower()

        if "sudo" in text:
            return "sudo_command"

        if re.search(r"(^|[/\s])su($|\s)", text):
            return "su_command"

        return "process_exec"

    if record == "EXECVE":
        if (
            euid == 0
            and uid is not None
            and uid != 0
            and (process_name or "").lower() in _SUID_EXEC_NAMES
        ):
            return "suid_exec"
        return _classify_process(process_name, command_line)

    if record == "PATH":
        return _classify_path(target_path, op, message)

    if record == "SYSCALL":
        # SYSCALL records without a target path are routine heartbeats.
        if target_path:
            return _classify_path(target_path, op, message)

        return None

    if record == "AVC":
        return "privilege_change" if euid == 0 else None

    if euid == 0 and uid is not None and uid != 0:
        return "privilege_change"

    # Unknown audit records are not evidence.
    return None


def _classify_sysmon(
    event_id: int | None,
    process_name: str | None,
    command_line: str | None,
    dest_port: int | None,
    target_path: str | None = None,
    message: str | None = None,
) -> str | None:
    name = (process_name or "").lower()

    if event_id == 1:
        result = _classify_process(process_name, command_line)
        return "process_start" if result == "process_exec" else result

    if event_id == 3:
        if dest_port == 22 or name in {"ssh", "scp", "sftp"}:
            return "outbound_ssh"
        return "process_exec"

    if event_id == 11:
        if target_path:
            return _classify_path(target_path, "write", message) or "file_write"
        return "file_write"

    if event_id in {23, 26}:
        if target_path:
            return (
                _classify_path(target_path, "delete", message)
                or "file_delete"
            )
        return "file_delete"

    return None


def _parse_sysmon_xml(message: str | None) -> tuple[int | None, dict[str, str]]:
    """Parse Sysmon EventID and ``<Data Name="...">`` fields from the message."""

    if not message:
        return None, {}

    data = {
        name: html.unescape(value).strip()
        for name, value in _SYSMON_DATA_RE.findall(message)
    }

    match = _SYSMON_EVENT_ID_RE.search(message)
    event_id = _safe_int(match.group(1)) if match else _safe_int(
        data.get("EventID")
    )

    return event_id, data


# ---------------------------------------------------------------------------
# Repository
# ---------------------------------------------------------------------------


class ElasticsearchOSLogRepository:
    """Read-only OS telemetry repository backed by Elasticsearch."""

    def __init__(
        self,
        client: ElasticsearchClient | None = None,
        indices: str | list[str] | None = None,
        post_login_window_minutes: int | None = None,
        default_limit: int | None = None,
    ) -> None:
        # Match os_agent/llm.py: load both env files before the client reads
        # ES_URL / ES_READONLY_API_KEY.
        load_dotenv(PROJECT_ROOT / ".env")
        load_dotenv(BACKEND_ROOT / ".env")

        self._client = client if client is not None else ElasticsearchClient()

        self._indices = self._resolve_indices(indices)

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

    # ---------------------------------------------------------------- config

    def _resolve_indices(self, indices: str | list[str] | None) -> list[str]:
        candidates: list[str] = []

        if isinstance(indices, str):
            candidates = [
                item.strip() for item in indices.split(",") if item.strip()
            ]
        elif isinstance(indices, list):
            candidates = [str(item).strip() for item in indices if str(item).strip()]

        if not candidates:
            configured = os.getenv("ES_OS_INDICES", "").strip()
            if configured:
                candidates = [
                    item.strip()
                    for item in configured.split(",")
                    if item.strip()
                ]

        if not candidates:
            candidates = list(
                getattr(self._client, "default_indices", []) or []
            )

        if not candidates:
            candidates = list(DEFAULT_OS_INDICES)

        return candidates

    # --------------------------------------------------------------- queries

    def _build_query(
        self,
        *,
        host: str | None,
        dest_ip: str | None,
        source_ip: str | None,
        start_time: datetime | None,
        end_time: datetime | None,
        size: int = FETCH_SIZE,
        extra_filters: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        filters: list[dict[str, Any]] = []

        if start_time is not None or end_time is not None:
            bounds: dict[str, str] = {}
            if start_time is not None:
                bounds["gte"] = start_time.isoformat()
            if end_time is not None:
                bounds["lte"] = end_time.isoformat()
            filters.append({"range": {"@timestamp": bounds}})

        if host is not None:
            variants = list(
                dict.fromkeys([host, host.lower(), host.upper()])
            )
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"terms": {"host.name": variants}},
                            {"terms": {"host.hostname": variants}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        elif dest_ip is not None:
            canonical = _canonical_ip(dest_ip) or dest_ip
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"destination.ip": canonical}},
                            {"term": {"host.ip": canonical}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        if source_ip is not None:
            canonical_source = _canonical_ip(source_ip) or source_ip
            filters.append({"term": {"source.ip": canonical_source}})

        if extra_filters:
            filters.extend(extra_filters)

        return {
            "size": size,
            "track_total_hits": True,
            "_source": list(ES_OS_SOURCE_FIELDS),
            "sort": [{"@timestamp": "asc"}],
            "query": {
                "bool": {
                    "filter": filters,
                    "must_not": list(NON_OS_TELEMETRY_FILTERS),
                }
            },
        }

    def _fetch_events(
        self,
        *,
        host: str | None,
        dest_ip: str | None,
        source_ip: str | None,
        start_time: datetime | None,
        end_time: datetime | None,
        extra_filters: list[dict[str, Any]] | None = None,
    ) -> list[dict]:
        query = self._build_query(
            host=host,
            dest_ip=dest_ip,
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
            extra_filters=extra_filters,
        )

        response = self._client.search(query=query, indices=self._indices)

        if not isinstance(response, dict):
            raise ElasticsearchClientError(
                "Invalid Elasticsearch response for OS logs"
            )

        hits_data = response.get("hits")

        if not isinstance(hits_data, dict):
            raise ElasticsearchClientError(
                "Missing Elasticsearch hits for OS logs"
            )

        hits = hits_data.get("hits")

        if not isinstance(hits, list):
            raise ElasticsearchClientError(
                "Invalid Elasticsearch hits for OS logs"
            )

        events = []

        for hit in hits:
            event = self._normalize_es_hit(hit)

            if event is not None:
                events.append(event)

        return _sorted_events(events)

    # ----------------------------------------------------------- normalizing

    def _normalize_es_hit(self, hit: dict[str, Any]) -> dict | None:
        """Convert one Elasticsearch hit into a normalized OS event.

        Returns ``None`` for non-OS telemetry and routine auditd noise.
        """

        if not isinstance(hit, dict):
            return None

        source = hit.get("_source") or {}

        if not isinstance(source, dict):
            return None

        message = _source_value(source, "message")
        raw_message = str(message) if message is not None else ""

        audit = _dict_section(source, "auditd.log")
        sysmon = _dict_section(source, "sysmon")

        log_source = str(
            _source_value(source, "log_source") or ""
        ).strip().lower()
        systemd_unit = str(
            _source_value(source, "systemd.unit") or ""
        ).strip().lower()
        app_name = str(
            _source_value(source, "log.syslog.appname")
            or _source_value(source, "journald.process.name")
            or ""
        ).strip().lower()
        event_action = str(
            _source_value(source, "event.action") or ""
        ).strip().lower()
        event_outcome = str(
            _source_value(source, "event.outcome") or ""
        ).strip().lower()
        log_file_path = str(
            _source_value(source, "log.file.path") or ""
        ).strip().lower()

        is_sysmon = log_source == "sysmon"
        is_auditd = bool(audit) or log_file_path.endswith("/audit/audit.log")
        is_ssh = (
            log_source == "ssh"
            or systemd_unit in {"ssh.service", "sshd.service"}
            or app_name in {"sshd", "sshd-session"}
            or event_action == "ssh_login"
        )

        host_name = _first_scalar(_source_value(source, "host.name"))
        host_hostname = _first_scalar(_source_value(source, "host.hostname"))
        host = host_name or host_hostname

        source_ip = _first_scalar(_source_value(source, "source.ip"))

        dest_ip = _first_scalar(_source_value(source, "destination.ip"))
        if dest_ip is None:
            dest_ip = _first_scalar(_source_value(source, "host.ip"))

        dest_port = _safe_int(
            _first_scalar(_source_value(source, "destination.port"))
        )

        user_id = _safe_int(
            _first_scalar(_source_value(source, "user.id"))
        )
        effective_user_id = _safe_int(
            _first_scalar(_source_value(source, "user.effective.id"))
        )

        username = _source_value(source, "user.name")
        if username is None:
            username = sysmon.get("user")
        if username is None:
            username = audit.get("acct")

        process_name = _basename(
            _source_value(source, "process.name")
            or _source_value(source, "log.syslog.appname")
            or _source_value(source, "journald.process.name")
        )
        command_line = _source_value(source, "process.command_line")

        file_path = _source_value(source, "file.path")
        if not file_path:
            file_directory = _source_value(source, "file.directory")
            file_name = _source_value(source, "file.name")
            if file_directory and file_name:
                file_path = posixpath.join(
                    str(file_directory), str(file_name)
                )
            elif file_name:
                file_path = file_name
        target_path = _abs_path(file_path)

        pid = _safe_int(
            _first_scalar(_source_value(source, "process.pid"))
        )
        ppid = _safe_int(
            _first_scalar(_source_value(source, "process.parent.pid"))
        )

        uid = user_id
        euid = effective_user_id

        session_id: str | None = None

        if audit:
            uid = _safe_int(audit.get("uid")) if audit.get("uid") is not None else uid
            euid = _safe_int(audit.get("euid")) if audit.get("euid") is not None else euid
            session_id = _session_value(audit.get("ses"))

            audit_pid = _safe_int(audit.get("pid"))
            audit_ppid = _safe_int(audit.get("ppid"))
            if audit_pid is not None:
                pid = audit_pid
            if audit_ppid is not None:
                ppid = audit_ppid

            if username is None:
                username = audit.get("acct")

            if process_name is None:
                process_name = _basename(
                    audit.get("comm") or audit.get("exe")
                )

            if command_line is None:
                command_line = audit.get("cmd") or audit.get("exe")

            if target_path is None:
                target_path = _abs_path(audit.get("name"))

        if is_sysmon:
            xml_event_id, xml = _parse_sysmon_xml(message)

            # Filebeat's journald input reports the sysmon daemon PID, not the
            # event's process. Always trust the XML fields for sysmon.
            pid = _safe_int(xml.get("ProcessId"))
            ppid = _safe_int(xml.get("ParentProcessId"))

            image = sysmon.get("image") or xml.get("Image")
            if image is not None:
                process_name = _basename(image)

            xml_command = sysmon.get("command_line") or xml.get("CommandLine")
            if xml_command is not None:
                command_line = xml_command

            sysmon_user = sysmon.get("user") or xml.get("User")
            if sysmon_user is not None:
                username = sysmon_user

            if target_path is None:
                target_path = _abs_path(xml.get("TargetFilename"))

            if source_ip is None:
                source_ip = xml.get("SourceIp")
            if dest_ip is None:
                dest_ip = xml.get("DestinationIp")

            if dest_port is None:
                dest_port = _safe_int(xml.get("DestinationPort"))

            xml_session = _session_value(xml.get("TerminalSessionId"))
            if xml_session is not None:
                session_id = xml_session

            event_id = (
                _safe_int(sysmon.get("event_id"))
                or _safe_int(_source_value(source, "event.code"))
                or xml_event_id
            )
        else:
            event_id = _safe_int(_source_value(source, "event.code"))

        if session_id is None and is_ssh and pid is not None:
            session_id = f"sshd-{pid}"

        if is_sysmon:
            event_type = _classify_sysmon(
                event_id,
                process_name,
                command_line,
                dest_port,
                target_path,
                str(message) if message is not None else None,
            )
        elif is_auditd:
            event_type = _classify_auditd(
                audit,
                message=str(message) if message is not None else None,
                process_name=process_name,
                command_line=command_line,
                target_path=target_path,
                uid=uid,
                euid=euid,
            )
        elif is_ssh:
            event_type = _classify_ssh(
                str(message) if message is not None else None,
                event_action,
                event_outcome,
            )
        else:
            event_type = _classify_generic(
                message=str(message) if message is not None else None,
                event_action=event_action,
                event_outcome=event_outcome,
                process_name=process_name,
                command_line=command_line,
                target_path=target_path,
            )

        if event_type is None:
            return None

        normalized = {
            "event_id": hit.get("_id"),
            "timestamp": _source_value(source, "@timestamp"),
            "host": host,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "username": username,
            "uid": uid,
            "euid": euid,
            "session_id": session_id,
            "pid": pid,
            "ppid": ppid,
            "process_name": process_name,
            "command_line": command_line,
            "target_path": target_path,
            "event_type": event_type,
            "raw_message": raw_message,
        }

        return {
            field: normalized.get(field)
            for field in OS_EVENT_FIELDS
        }

    # ------------------------------------------------------------- contract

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
            # Validate before sending the query.
            ip_address(source_ip)

        norm_start, norm_end, effective_limit = (
            _resolve_time_bounds_and_limit(
                start_time,
                end_time,
                limit,
                self._default_limit,
            )
        )

        extra_filters = (
            None if source_ip is not None else list(AUTH_TELEMETRY_FILTERS)
        )

        events = self._fetch_events(
            host=host,
            dest_ip=dest_ip,
            source_ip=source_ip,
            start_time=norm_start,
            end_time=norm_end,
            extra_filters=extra_filters,
        )

        selected = [
            event
            for event in events
            if event["event_type"] in AUTH_AND_ACCOUNT_EVENT_TYPES
            and _matches_username(event, username)
        ]

        return _sorted_events(selected)[:effective_limit]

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
        """Return correlated post-login activity for ``username``.

        Deliberately never filters the Elasticsearch query on ``source.ip``:
        host telemetry (pam, sudo, auditd) has no client address.
        """

        norm_start, norm_end, effective_limit = (
            _resolve_time_bounds_and_limit(
                start_time,
                end_time,
                limit,
                self._default_limit,
            )
        )

        if not username:
            return []

        window = (
            window_minutes
            if window_minutes is not None
            else self._post_login_window_minutes
        )

        events = self._fetch_events(
            host=host,
            dest_ip=dest_ip,
            source_ip=None,
            start_time=norm_start,
            end_time=norm_end,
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
        norm_start, norm_end, effective_limit = (
            _resolve_time_bounds_and_limit(
                start_time,
                end_time,
                limit,
                self._default_limit,
            )
        )

        events = self._fetch_events(
            host=host,
            dest_ip=dest_ip,
            source_ip=None,
            start_time=norm_start,
            end_time=norm_end,
        )

        requested_proc = (
            _process_basename(process_name)
            if process_name is not None
            else None
        )

        selected = []

        for event in events:
            if event["event_type"] not in PROCESS_LINEAGE_EVENT_TYPES:
                continue
            if not _matches_username(event, username):
                continue
            if session_id is not None and event["session_id"] != session_id:
                continue
            if pid is not None and event.get("pid") != pid:
                continue
            if ppid is not None and event.get("ppid") != ppid:
                continue
            if requested_proc is not None and (
                _process_basename(event.get("process_name")) != requested_proc
            ):
                continue

            selected.append(event)

        return _sorted_events(selected)[:effective_limit]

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
        norm_start, norm_end, effective_limit = (
            _resolve_time_bounds_and_limit(
                start_time,
                end_time,
                limit,
                self._default_limit,
            )
        )

        events = self._fetch_events(
            host=host,
            dest_ip=dest_ip,
            source_ip=None,
            start_time=norm_start,
            end_time=norm_end,
        )

        path_needle = (
            target_path.strip().lower()
            if target_path is not None and target_path.strip()
            else None
        )

        selected = []

        for event in events:
            if event["event_type"] not in FILE_PERSISTENCE_EVASION_EVENT_TYPES:
                continue
            if not _matches_username(event, username):
                continue
            if path_needle is not None and path_needle not in str(
                event.get("target_path") or ""
            ).lower():
                continue

            selected.append(event)

        return _sorted_events(selected)[:effective_limit]


def _classify_generic(
    *,
    message: str | None,
    event_action: str | None,
    event_outcome: str | None,
    process_name: str | None,
    command_line: str | None,
    target_path: str | None,
) -> str | None:
    text = (message or "").lower()

    if event_action == "ssh_login" or "sshd" in text:
        result = _classify_ssh(message, event_action, event_outcome)
        if result is not None:
            return result

    if target_path:
        result = _classify_path(target_path, "", message)
        if result is not None:
            return result

    if "sudo" in text:
        return "sudo_command"

    if re.search(r"\bsu\b", text):
        return "su_command"

    if process_name:
        return _classify_process(process_name, command_line)

    return None


__all__ = [
    "AUDITD_NOISE_RECORD_TYPES",
    "AUTH_TELEMETRY_FILTERS",
    "DEFAULT_OS_INDICES",
    "ES_OS_SOURCE_FIELDS",
    "ElasticsearchOSLogRepository",
    "FETCH_SIZE",
    "NON_OS_TELEMETRY_FILTERS",
]