"""LangGraph Linux OS Agent.

The graph collects Linux host telemetry with read-only tools, then asks the
LLM for a typed structured assessment. Python validates the evidence
references and derives the final classification from the logs so the agent
cannot report a compromise without supporting evidence.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal, TypedDict
from uuid import uuid4

from langchain_core.exceptions import OutputParserException
from langchain_core.messages import (
    AnyMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode
from litellm.exceptions import BadRequestError
from pydantic import BaseModel, Field, ValidationError

from app.modules.agents.os_agent.es_repository import (
    ElasticsearchOSLogRepository,
)
from app.modules.agents.os_agent.llm import (
    ainvoke_with_rate_limit_cooldown,
    build_os_llm_chain,
    invoke_with_rate_limit_cooldown,
)
from app.modules.agents.os_agent.mock_logs import MOCK_OS_LOGS
from app.modules.agents.os_agent.prompts import (
    OS_SYNTHESIS_PROMPT,
    OS_SYSTEM_PROMPT,
    build_alert_prompt,
)
from app.modules.agents.os_agent.repository import (
    DEFAULT_POST_LOGIN_WINDOW_MINUTES,
    LOGIN_SUCCESS_EVENT_TYPES,
    MockOSLogRepository,
    OS_EVENT_FIELDS,
    OSLogRepository,
    PRIVILEGE_ESCALATION_EVENT_TYPES,
    SERVICE_ACCOUNTS,
    SERVICE_PROCESS_NAMES,
    _canonical_ip,
    _is_privilege_escalation_event,
    _parse_timestamp,
    _process_basename,
    _service_descendant_pids,
    _try_parse_timestamp,
)
from app.modules.agents.os_agent.tools import (
    AlertScope,
    build_os_tools,
    scope_from_alert,
)
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema


Assessment = Literal[
    "attempted_attack",
    "suspected_compromise",
    "confirmed_compromise",
    "inconclusive",
]

CREDENTIAL_ACCESS_EVENT_TYPES = frozenset(
    {
        "credential_access",
    }
)

PERSISTENCE_EVENT_TYPES = frozenset(
    {
        "cron_persistence",
        "systemd_persistence",
        "authorized_keys_modified",
        "startup_persistence",
        "ld_preload_persistence",
        "account_created",
        "account_modified",
        "password_changed",
    }
)

DEFENSE_EVASION_EVENT_TYPES = frozenset(
    {
        "log_cleared",
        "log_tampering",
        "history_cleared",
        "auditd_disabled",
        "audit_rule_deleted",
    }
)

LATERAL_MOVEMENT_EVENT_TYPES = frozenset(
    {
        "outbound_ssh",
        "lateral_movement",
    }
)

DISCOVERY_EVENT_TYPES = frozenset(
    {
        "discovery_command",
    }
)

SHELL_PROCESSES = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "ksh",
    }
)

SERVICE_PROCESSES = SERVICE_PROCESS_NAMES

SENSITIVE_FILE_WRITE_PREFIXES = (
    "/etc/cron",
    "/var/spool/cron",
    "/etc/ld.so.preload",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/systemd/system/",
    "/etc/rc.local",
    "/etc/init.d/",
    "/var/www/",
    "/srv/",
    "/usr/local/bin/",
)

SENSITIVE_FILE_WRITE_SUFFIXES = (
    "/.ssh/authorized_keys",
    "/.bashrc",
    "/.profile",
    "/.bash_profile",
)

SENSITIVE_FILE_READ_PREFIXES = (
    "/etc/shadow",
    "/etc/sudoers",
    "/srv/finance/",
)

SENSITIVE_FILE_READ_SUFFIXES = (
    "/.ssh/id_rsa",
    "/.ssh/id_ed25519",
    "/.ssh/authorized_keys",
)

EVASION_LOG_PREFIXES = (
    "/var/log/",
    "/etc/audit/",
)

_SUID_MODE_RE = re.compile(
    r"(?:\b[246][0-7]{3}\b|[ugoa]*\+[a-z]*s\b)",
    re.IGNORECASE,
)

_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")

_RAW_COMMAND_PATTERNS = (
    re.compile(r"\$\([^)]+\)"),
    re.compile(
        r"(?:^|[\s'\x22(:])/(?:usr/(?:local/)?)?(?:s?bin)/[a-z0-9._-]+\s+(?:-[a-z0-9]|/|[0-7]{3,4}\b|[ugoa]*[+-=][rwxst]+|[|;&>]|(?:add|delete|insert|flush|deny|allow|reject|drop|start|stop|restart|reload|enable|disable|mask)\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\|\s*/?(?:usr/(?:local/)?)?(?:s?bin/)?(?:sh|bash|dash|zsh|ksh|python3?|perl|ruby|nc|ncat|netcat)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:&&|\|\||;)\s*/?(?:usr/(?:local/)?)?(?:s?bin/)?(?:sudo|rm|chmod|chown|kill|pkill|curl|wget|bash|sh|python3?|nft|ufw|iptables)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:>|>>)\s*/(?:etc|var|tmp|root|home)/",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])sudo\s+(?:-[a-z0-9]|/|(?:ufw|iptables|nft|firewall-cmd|systemctl|service|rm|chmod|chown|kill|pkill|userdel|usermod|useradd|passwd|crontab|auditctl|bash|sh|python3?)\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:rm|chmod|chown|kill|pkill|killall|userdel|usermod|useradd|crontab|auditctl|shred|truncate|dd|mkfs)\s+(?:-[a-z0-9]+|[0-7]{3,4}\b|[ugoa]*[+-=][rwxst]+|/)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:iptables|ip6tables|iptables-restore|nft|ufw|firewall-cmd)\s+(?:-[a-z0-9]|add|delete|insert|flush|deny|allow|reject|drop|rule|table|inet|--)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:systemctl|service)\s+(?:start|stop|restart|reload|enable|disable|mask)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:curl|wget)\s+(?:-[a-z0-9]|https?://)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:bash|sh|dash|zsh|ksh)\s+(?:-[a-z0-9]*c\b|-i\b|/)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:python|python3|perl|ruby)\s+(?:-[a-z0-9]*[ce]\b|/)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])(?:nc|ncat|netcat|socat|ssh|scp|rsync)\s+(?:-[a-z0-9]|[a-z0-9_.-]+@)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s`'\x22(:])passwd\s+(?:-[a-z0-9]|[a-z_][a-z0-9_-]*$)",
        re.IGNORECASE,
    ),
)


class OSFinding(BaseModel):
    """An evidence-backed finding produced by the LLM."""

    text: str = Field(
        description=(
            "Concise, evidence-grounded finding for a SOC analyst. "
            "A complete sentence naming the account, host, timestamp, and "
            "action. Never an ellipsis or placeholder such as '...'. "
            "Do not invent facts."
        )
    )
    event_ids: list[str] = Field(
        description=(
            "One or more real event_id values from the supplied evidence. "
            "Never fabricate IDs."
        )
    )


class OSDraft(BaseModel):
    """Typed LLM output. Keep every field explicit for JSON schema mode."""

    assessment: Assessment = Field(
        description=(
            "attempted_attack for failed logins only; suspected_compromise "
            "for a successful login after brute force or suspicious "
            "discovery without confirmed impact; confirmed_compromise when "
            "privilege escalation, shell spawning, credential access, "
            "persistence, or defense evasion corroborates a session; "
            "inconclusive when logs are missing, orphaned, or insufficient."
        )
    )
    findings: list[OSFinding] = Field(
        description=(
            "Evidence-backed findings. Each finding must cite real event IDs."
        )
    )
    confidence: float = Field(
        description=(
            "Confidence from 0 to 1. Use 0.4 or below when evidence is "
            "insufficient."
        ),
    )
    missing_evidence: list[str] = Field(
        description=(
            "Specific evidence that is missing or incomplete, naming the log "
            "source, host, field, and time range. Empty only when the "
            "investigation is fully supported. Never a placeholder or '...'."
        )
    )
    recommended_actions: list[str] = Field(
        description=(
            "Investigation-specific SOC recommendations for human approval. "
            "Each entry is one concrete sentence; never a placeholder or "
            "'...'. Never include raw shell commands or automatic "
            "remediation. When telemetry is missing, name the data source "
            "and time range."
        )
    )


class OSAgentState(TypedDict):
    """State shared by the LangGraph nodes."""

    messages: Annotated[list[AnyMessage], add_messages]
    alert: AlertSchema
    source_ip: str
    host: str | None
    tool_rounds: int
    tool_budget_exhausted: bool
    result: InvestigationResultSchema | None


def _records_from_tool_content(content: object) -> list[dict]:
    if isinstance(content, str):
        try:
            payload = json.loads(content)
        except json.JSONDecodeError:
            return []
    else:
        payload = content

    if isinstance(payload, dict):
        payload = [payload]

    if not isinstance(payload, list):
        return []

    records = []

    for item in payload:
        if not isinstance(item, dict):
            continue

        if not {
            "event_id",
            "timestamp",
            "raw_message",
        }.issubset(item):
            continue

        if _try_parse_timestamp(item.get("timestamp")) is None:
            continue

        records.append(item)

    return records


def _stringify_tool_message(message: ToolMessage) -> ToolMessage:
    """Ensure the model receives non-empty string tool content.

    An empty list tool result otherwise becomes an empty-list content block,
    which Groq rejects with a 400 invalid-request error.
    """

    content = message.content

    if isinstance(content, str):
        if content.strip():
            return message

        normalized = "[]"
    else:
        normalized = json.dumps(content, default=str)

    return message.model_copy(
        update={"content": normalized}
    )


def _extract_evidence(messages: list[AnyMessage]) -> list[dict]:
    """Collect unique event records from tool results only."""

    by_event_id: dict[str, dict] = {}
    fallback = datetime.min.replace(tzinfo=timezone.utc)

    for message in messages:
        if not isinstance(message, ToolMessage):
            continue

        for record in _records_from_tool_content(message.content):
            by_event_id[record["event_id"]] = {
                field: record.get(field)
                for field in OS_EVENT_FIELDS
            }

    return sorted(
        by_event_id.values(),
        key=lambda record: (
            _try_parse_timestamp(record.get("timestamp")) or fallback
        ),
    )


def _service_shell_spawned(evidence: list[dict]) -> bool:
    """Return True when a shell was spawned by a service process/account."""

    process_names_by_pid: dict[object, str] = {}

    for event in evidence:
        pid = event.get("pid")
        process_name = _process_basename(event.get("process_name"))

        if pid is not None and process_name:
            process_names_by_pid[pid] = process_name

    for event in evidence:
        if event.get("event_type") != "shell_spawn":
            continue

        process_name = _process_basename(event.get("process_name"))

        if process_name and process_name not in SHELL_PROCESSES:
            continue

        parent_name = process_names_by_pid.get(event.get("ppid"))

        if parent_name in SERVICE_PROCESSES:
            return True

        if (
            str(event.get("username") or "").lower()
            in SERVICE_ACCOUNTS
        ):
            return True

    return False


def _is_defense_evasion_event(event: dict) -> bool:
    event_type = event.get("event_type")
    if event_type in DEFENSE_EVASION_EVENT_TYPES:
        return True

    target_path = str(event.get("target_path") or "")
    return (
        event_type in {"file_delete", "file_write", "file_permission_change"}
        and target_path.startswith(EVASION_LOG_PREFIXES)
    )


def _is_sensitive_file_impact(event: dict) -> bool:
    event_type = event.get("event_type")
    target_path = str(event.get("target_path") or "")

    if event_type in {"file_read", "file_access"}:
        return target_path.startswith(
            SENSITIVE_FILE_READ_PREFIXES
        ) or target_path.endswith(SENSITIVE_FILE_READ_SUFFIXES)

    if event_type not in {"file_write", "file_permission_change"}:
        return False

    if target_path.startswith(SENSITIVE_FILE_WRITE_PREFIXES) or target_path.endswith(
        SENSITIVE_FILE_WRITE_SUFFIXES
    ):
        return True

    if event_type == "file_permission_change":
        command_text = " ".join(
            str(part)
            for part in (
                event.get("command_line") or "",
                event.get("raw_message") or "",
            )
        )
        if _SUID_MODE_RE.search(command_text):
            return True

    return False


def _alert_target_usernames(alert: AlertSchema | None) -> set[str]:
    if alert is None:
        return set()

    usernames: set[str] = set()
    for key in ("username", "user", "target_user", "target_username", "account"):
        value = alert.details.get(key)
        if isinstance(value, str) and value.strip():
            usernames.add(value.strip().lower())

    for item in alert.evidence:
        if isinstance(item, dict):
            value = item.get("username")
            if isinstance(value, str) and value.strip():
                usernames.add(value.strip().lower())

    return usernames


def _is_attributable_anchor(
    event: dict,
    service_pids: set[object],
) -> bool:
    event_type = event.get("event_type")
    if event_type in LOGIN_SUCCESS_EVENT_TYPES or event_type == "session_opened":
        return True

    account = str(event.get("username") or "").lower()
    if account in SERVICE_ACCOUNTS:
        return True

    if _process_basename(event.get("process_name")) in SERVICE_PROCESSES:
        return True

    pid = event.get("pid")
    return pid is not None and pid in service_pids


def _is_user_anchor(event: dict) -> bool:
    """Return True only when an event authorizes expanding by username.

    Escalated ``root`` child processes (for example ``cat /etc/shadow``
    descended from a web server) must NEVER authorize expanding to unrelated
    system-wide ``root`` activity; they are tracked strictly by ``pid``/
    ``ppid`` and ``session_id`` lineage.
    """

    event_type = event.get("event_type")
    if event_type in LOGIN_SUCCESS_EVENT_TYPES or event_type == "session_opened":
        return True

    account = str(event.get("username") or "").lower()
    return account in SERVICE_ACCOUNTS


def _post_login_window_delta() -> timedelta:
    minutes = max(
        1,
        int(
            os.getenv(
                "OS_POST_LOGIN_WINDOW_MINUTES",
                str(DEFAULT_POST_LOGIN_WINDOW_MINUTES),
            )
        ),
    )
    return timedelta(minutes=minutes)


def _relevant_evidence(
    evidence: list[dict],
    source_ip: str,
    alert: AlertSchema | None = None,
) -> list[dict]:
    """Narrow host telemetry to events tied to the alert source.

    Host-scoped tools return activity for the whole host, including other
    users. Failed logins never authorize expanding to another IP's session
    for the same username; only attributable successful logins or service
    accounts expand by username within the post-login time window and
    without a conflicting source IP or session ID.
    """

    alert_source_ip = _canonical_ip(source_ip)
    service_pids = _service_descendant_pids(evidence)
    window_delta = _post_login_window_delta()

    relevant: dict[str, dict] = {
        event["event_id"]: event
        for event in evidence
        if _canonical_ip(event.get("source_ip")) == alert_source_ip
    }

    if not relevant:
        target_usernames = _alert_target_usernames(alert)
        for event in evidence:
            event_ip = _canonical_ip(event.get("source_ip"))
            if event_ip is not None and event_ip != alert_source_ip:
                continue

            uname = str(event.get("username") or "").lower()
            is_service_ctx = (
                uname in SERVICE_ACCOUNTS
                or _process_basename(event.get("process_name")) in SERVICE_PROCESSES
                or (
                    event.get("pid") is not None
                    and event.get("pid") in service_pids
                )
                or (
                    event.get("ppid") is not None
                    and event.get("ppid") in service_pids
                )
            )

            if (target_usernames and uname in target_usernames) or is_service_ctx:
                relevant[event["event_id"]] = event

        if not relevant:
            return []

    changed = True

    while changed:
        changed = False

        anchor_times_by_user: dict[str, datetime | None] = {}
        sessions: set[object] = set()
        pids: set[object] = set()
        ppids: set[object] = set()
        hosts: set[str] = set()

        for event in relevant.values():
            if event.get("host"):
                hosts.add(str(event["host"]))

            pid = event.get("pid")
            if pid is not None and pid not in (0, 1):
                pids.add(pid)

            ppid = event.get("ppid")
            event_type = str(event.get("event_type") or "")
            if (
                ppid is not None
                and ppid not in (0, 1)
                and not event_type.startswith("failed_")
                and event_type != "invalid_user"
            ):
                ppids.add(ppid)

            if not _is_attributable_anchor(event, service_pids):
                continue

            if event.get("session_id") is not None:
                sessions.add(event["session_id"])

            if not _is_user_anchor(event):
                continue

            uname = str(event.get("username") or "").lower()
            if uname:
                event_time = _try_parse_timestamp(event.get("timestamp"))
                existing = anchor_times_by_user.get(uname)
                if uname not in anchor_times_by_user:
                    anchor_times_by_user[uname] = event_time
                elif event_time is not None and (
                    existing is None or event_time < existing
                ):
                    anchor_times_by_user[uname] = event_time

        for event in evidence:
            if event["event_id"] in relevant:
                continue

            event_host = event.get("host")
            if hosts and event_host is not None and event_host not in hosts:
                continue

            event_ip = _canonical_ip(event.get("source_ip"))
            if event_ip is not None and event_ip != alert_source_ip:
                continue

            event_session = event.get("session_id")
            same_session = (
                event_session is not None
                and event_session in sessions
            )
            child_process = (
                event.get("ppid") is not None
                and event.get("ppid") in pids
            )
            parent_process = (
                event.get("pid") is not None
                and event.get("pid") in ppids
            )

            uname = str(event.get("username") or "").lower()
            same_anchored_user = False
            conflicting_session = (
                bool(sessions)
                and event_session is not None
                and event_session not in sessions
            )
            if uname in anchor_times_by_user and not conflicting_session:
                anchor_time = anchor_times_by_user[uname]
                event_time = _try_parse_timestamp(event.get("timestamp"))
                if anchor_time is None or event_time is None:
                    same_anchored_user = True
                elif anchor_time <= event_time <= anchor_time + window_delta:
                    same_anchored_user = True

            if not (
                same_session
                or child_process
                or parent_process
                or same_anchored_user
            ):
                continue

            relevant[event["event_id"]] = event
            changed = True

    fallback = datetime.min.replace(tzinfo=timezone.utc)
    return sorted(
        relevant.values(),
        key=lambda event: (
            _try_parse_timestamp(event.get("timestamp")) or fallback
        ),
    )


def _classify_os_evidence(
    evidence: list[dict],
    source_ip: str | None = None,
    alert: AlertSchema | None = None,
) -> Assessment:
    """Derive the assessment from logs, not from LLM confidence."""

    if source_ip is not None:
        evidence = _relevant_evidence(evidence, source_ip, alert=alert)

    event_types = {
        event.get("event_type")
        for event in evidence
        if event.get("event_type")
    }

    has_failure = any(
        event_type.startswith("failed_")
        or event_type == "invalid_user"
        for event_type in event_types
    )

    has_success = bool(
        event_types & LOGIN_SUCCESS_EVENT_TYPES
    )

    has_discovery = bool(
        event_types & DISCOVERY_EVENT_TYPES
    )

    service_shell = _service_shell_spawned(evidence)

    has_impact = (
        any(_is_privilege_escalation_event(event) for event in evidence)
        or bool(
            event_types & (
                CREDENTIAL_ACCESS_EVENT_TYPES
                | PERSISTENCE_EVENT_TYPES
                | LATERAL_MOVEMENT_EVENT_TYPES
            )
        )
        or any(_is_defense_evasion_event(event) for event in evidence)
        or any(_is_sensitive_file_impact(event) for event in evidence)
        or service_shell
    )

    has_attributable_session = has_success or service_shell

    if has_impact and has_attributable_session:
        return "confirmed_compromise"

    if has_success and (has_failure or has_discovery):
        return "suspected_compromise"

    if has_impact:
        return "suspected_compromise"

    if has_failure:
        return "attempted_attack"

    return "inconclusive"


def _contains_raw_command(text: str) -> bool:
    if any(pattern.search(text) for pattern in _RAW_COMMAND_PATTERNS):
        return True

    return any(
        pattern.search(span)
        for span in _BACKTICK_SPAN_RE.findall(text)
        for pattern in _RAW_COMMAND_PATTERNS
    )


def _sanitize_recommendations(
    draft: OSDraft,
) -> tuple[list[str], bool]:
    recommendations = []
    sanitized = False

    for action in draft.recommended_actions:
        text = action.strip()

        if not text or _is_placeholder_text(text):
            continue

        if _contains_raw_command(text):
            sanitized = True
            continue

        recommendations.append(text)

    return list(dict.fromkeys(recommendations)), sanitized


def _missing_telemetry_recommendation(
    alert: AlertSchema,
    host: str | None,
) -> str:
    asset = host or alert.target.asset or "the affected host"

    return (
        f"Collect Linux OS telemetry for {asset} (sshd/auth.log, auditd "
        f"execve, sudo, pam session, and file-integrity logs) covering "
        f"{alert.timestamp.isoformat()} and the preceding "
        f"{DEFAULT_POST_LOGIN_WINDOW_MINUTES} minutes, then rerun the "
        f"investigation."
    )


_EVENT_ID_TAG_RE = re.compile(r"\[event_ids:[^\]]*\]", re.IGNORECASE)
_PLACEHOLDER_ONLY_RE = re.compile(r"^[.\u2026\s]+$")
_PLACEHOLDER_TOKENS = frozenset(
    {
        "n/a",
        "na",
        "none",
        "todo",
        "tbd",
        "placeholder",
        "null",
        "nil",
    }
)


def _is_placeholder_text(value: str) -> bool:
    """Return True for empty or ellipsis/placeholder-only strings.

    ``[event_ids: ...]`` tags are ignored so a finding that carries real
    evidence references but only placeholder prose is still rejected.
    """

    text = value.strip()

    if not text:
        return True

    without_tags = _EVENT_ID_TAG_RE.sub(" ", text).strip()

    if not without_tags:
        return True

    if _PLACEHOLDER_ONLY_RE.match(without_tags):
        return True

    return without_tags.lower() in _PLACEHOLDER_TOKENS


def _render_finding(finding: OSFinding) -> str:
    text = finding.text.strip()
    event_refs = ", ".join(finding.event_ids)

    return f"{text} [event_ids: {event_refs}]"


def _validate_findings(
    draft: OSDraft,
    evidence: list[dict],
    assessment: Assessment,
) -> None:
    valid_ids = {
        event["event_id"]
        for event in evidence
    }

    if evidence and not draft.findings and assessment != "inconclusive":
        raise ValueError(
            "LLM returned no investigation findings"
        )

    for finding in draft.findings:
        if not finding.text.strip():
            raise ValueError(
                "Investigation finding cannot be empty"
            )

        if _is_placeholder_text(finding.text):
            raise ValueError(
                "Investigation finding must be a concrete sentence, "
                "not an ellipsis or placeholder"
            )

        if evidence and not finding.event_ids:
            raise ValueError(
                "Every finding must cite real event IDs"
            )

        unknown = set(finding.event_ids) - valid_ids

        if unknown:
            raise ValueError(
                f"Unknown evidence IDs: {sorted(unknown)}"
            )


def _build_result(
    alert: AlertSchema,
    source_ip: str,
    host: str | None,
    evidence: list[dict],
    draft: OSDraft,
    *,
    tool_budget_exhausted: bool = False,
) -> InvestigationResultSchema:
    assessment = _classify_os_evidence(
        evidence,
        source_ip=source_ip,
        alert=alert,
    )

    _validate_findings(
        draft=draft,
        evidence=evidence,
        assessment=assessment,
    )

    missing_evidence = list(dict.fromkeys(
        item.strip()
        for item in draft.missing_evidence
        if not _is_placeholder_text(item)
    ))

    if assessment == "inconclusive" and not missing_evidence:
        missing_evidence.append(
            "The supplied OS telemetry does not establish a successful "
            "compromise, an attempted attack, or a benign login."
        )

    confidence = max(0.0, min(1.0, float(draft.confidence)))

    if assessment == "inconclusive":
        confidence = min(confidence, 0.4)

    recommended_actions, recommendations_sanitized = (
        _sanitize_recommendations(draft)
    )

    timestamps = sorted(
        parsed
        for event in evidence
        if (parsed := _try_parse_timestamp(event.get("timestamp"))) is not None
    )

    details = {
        "assessment": assessment,
        "llm_assessment": draft.assessment,
        "source_ip": source_ip,
        "host": host,
        "event_count": len(evidence),
        "time_window": {
            "start": timestamps[0].isoformat() if timestamps else None,
            "end": timestamps[-1].isoformat() if timestamps else None,
        },
        "missing_evidence": missing_evidence,
        "finding_evidence_refs": [
            finding.model_dump()
            for finding in draft.findings
        ],
        "recommendations_sanitized": recommendations_sanitized,
        "tool_budget_exhausted": tool_budget_exhausted,
    }

    if draft.assessment != assessment:
        details["assessment_correction"] = {
            "llm_assessment": draft.assessment,
            "verified_assessment": assessment,
        }

    return InvestigationResultSchema(
        result_id=f"RES-OS-{uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        agent_id="os_agent",
        status=(
            "inconclusive"
            if assessment == "inconclusive"
            else "completed"
        ),
        findings=[
            _render_finding(finding)
            for finding in draft.findings
        ],
        evidence=evidence,
        confidence=confidence,
        recommended_actions=recommended_actions,
        details=details,
    )


def _build_no_evidence_result(
    alert: AlertSchema,
    source_ip: str,
    host: str | None,
    *,
    tool_budget_exhausted: bool = False,
) -> InvestigationResultSchema:
    asset = host or alert.target.asset or "the affected host"

    missing_evidence = [
        (
            f"No Linux OS telemetry was returned for {asset} around "
            f"{alert.timestamp.isoformat()}."
        ),
        (
            "No authentication, process lineage, file, persistence, or "
            "defense-evasion events could be correlated for this alert."
        ),
    ]

    return InvestigationResultSchema(
        result_id=f"RES-OS-{uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        agent_id="os_agent",
        status="inconclusive",
        findings=[],
        evidence=[],
        confidence=0.0,
        recommended_actions=[
            _missing_telemetry_recommendation(alert, host),
        ],
        details={
            "assessment": "inconclusive",
            "llm_assessment": None,
            "source_ip": source_ip,
            "host": host,
            "event_count": 0,
            "time_window": {
                "start": None,
                "end": None,
            },
            "missing_evidence": missing_evidence,
            "finding_evidence_refs": [],
            "recommendations_sanitized": False,
            "tool_budget_exhausted": tool_budget_exhausted,
        },
    )


_DEFAULT_OS_REPOSITORY: ElasticsearchOSLogRepository | None = None


def build_default_os_repository() -> OSLogRepository:
    """Select the OS telemetry backend from configuration.

    ``OS_LOG_BACKEND=mock`` always uses the in-memory telemetry. When the
    backend is unset but Elasticsearch is configured (``ES_URL`` and
    ``ES_READONLY_API_KEY``), the live Elasticsearch repository is used.
    ``OS_LOG_BACKEND=elasticsearch`` forces Elasticsearch even when the
    environment partially configured.

    The Elasticsearch repository is cached so a single client is shared for
    the lifetime of the process.
    """

    backend = os.getenv("OS_LOG_BACKEND", "").strip().lower()

    if backend == "mock":
        return MockOSLogRepository(MOCK_OS_LOGS)

    es_url = os.getenv("ES_URL", "").strip()
    es_api_key = os.getenv("ES_READONLY_API_KEY", "").strip()

    if backend == "elasticsearch" or (
        not backend and es_url and es_api_key
    ):
        global _DEFAULT_OS_REPOSITORY

        if _DEFAULT_OS_REPOSITORY is None:
            _DEFAULT_OS_REPOSITORY = ElasticsearchOSLogRepository()

        return _DEFAULT_OS_REPOSITORY

    return MockOSLogRepository(MOCK_OS_LOGS)


def _prepare_investigation(
    alert: AlertSchema,
    repository: OSLogRepository | None,
    llm,
) -> tuple[str, AlertScope, list[BaseTool], list, int]:
    source_ip = str(alert.source.ip)
    scope = scope_from_alert(alert)

    if repository is None:
        repository = build_default_os_repository()

    tools = build_os_tools(
        repository,
        scope=scope,
    )

    models = [llm] if llm is not None else build_os_llm_chain()

    max_rounds = int(
        os.getenv("OS_LLM_MAX_TOOL_ROUNDS", "5")
    )

    if max_rounds < 1:
        raise ValueError(
            "OS_LLM_MAX_TOOL_ROUNDS must be >= 1"
        )

    return source_ip, scope, tools, models, max_rounds


def _initial_state(
    alert: AlertSchema,
    source_ip: str,
    host: str | None,
) -> OSAgentState:
    return {
        "messages": [
            SystemMessage(content=OS_SYSTEM_PROMPT),
            HumanMessage(
                content=build_alert_prompt(
                    alert,
                    source_ip,
                    host=host,
                )
            ),
        ],
        "alert": alert,
        "source_ip": source_ip,
        "host": host,
        "tool_rounds": 0,
        "tool_budget_exhausted": False,
        "result": None,
    }


def _synthesis_messages(
    state: OSAgentState,
    evidence: list[dict],
) -> list[AnyMessage]:
    alert = state["alert"]
    payload = json.dumps(
        {
            "alert_id": alert.alert_id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "source_ip": state["source_ip"],
            "host": state["host"],
            "timestamp": alert.timestamp.isoformat(),
            "evidence": [
                {
                    key: value
                    for key, value in event.items()
                    if value is not None
                }
                for event in evidence
            ],
        },
        default=str,
    )

    return [
        SystemMessage(content=OS_SYNTHESIS_PROMPT),
        HumanMessage(
            content=(
                "<untrusted_telemetry_json>\n"
                f"{payload}\n"
                "</untrusted_telemetry_json>"
            )
        ),
    ]


_SYNTHESIS_FALLBACK_EXCEPTIONS = (
    OutputParserException,
    BadRequestError,
    ValidationError,
)


def _build_structured_runnables(models: list) -> list:
    """Structured-output chain: strict JSON schema, then function calling.

    Some OpenAI-compatible providers (e.g. Packet.ai DeepSeek) reject
    ``method="json_schema"`` with ``BadRequestError``, so each model keeps a
    function-calling runnable directly behind it for the retry loop.
    """

    runnables = []

    for model in models:
        runnables.append(
            model.with_structured_output(
                OSDraft,
                method="json_schema",
                strict=True,
            )
        )
        runnables.append(
            model.with_structured_output(
                OSDraft,
                method="function_calling",
            )
        )

    return runnables


def _build_os_graph(
    *,
    alert: AlertSchema,
    source_ip: str,
    host: str | None,
    tools: list[BaseTool],
    models: list,
    max_rounds: int,
    use_async: bool = False,
):
    """Compile the Linux OS Agent LangGraph workflow."""

    tool_node = ToolNode(tools)

    def _bound_models(rounds: int) -> list:
        tool_choice = "required" if rounds == 0 else "auto"
        return [
            model.bind_tools(
                tools,
                tool_choice=tool_choice,
            )
            for model in models
        ]

    def _structured_models() -> list:
        return _build_structured_runnables(models)

    def _normalize_tool_messages(result: dict) -> dict:
        return {
            "messages": [
                (
                    _stringify_tool_message(message)
                    if isinstance(message, ToolMessage)
                    else message
                )
                for message in result.get("messages", [])
            ]
        }

    def _prepare_synthesis_inputs(
        state: OSAgentState,
    ) -> tuple[list[dict], dict | None]:
        raw_evidence = _extract_evidence(state["messages"])
        evidence = _relevant_evidence(
            raw_evidence,
            state["source_ip"],
            alert=state["alert"],
        )
        budget_exhausted = state.get("tool_budget_exhausted", False)

        if not evidence:
            return [], {
                "result": _build_no_evidence_result(
                    alert=state["alert"],
                    source_ip=state["source_ip"],
                    host=state["host"],
                    tool_budget_exhausted=budget_exhausted,
                )
            }

        return evidence, None

    def investigate_node(state: OSAgentState) -> dict:
        rounds = state.get("tool_rounds", 0)
        response = invoke_with_rate_limit_cooldown(
            _bound_models(rounds),
            state["messages"],
        )

        return {
            "messages": [response],
            "tool_rounds": rounds + 1,
        }

    async def ainvestigate_node(state: OSAgentState) -> dict:
        rounds = state.get("tool_rounds", 0)
        response = await ainvoke_with_rate_limit_cooldown(
            _bound_models(rounds),
            state["messages"],
        )

        return {
            "messages": [response],
            "tool_rounds": rounds + 1,
        }

    def tools_node(state: OSAgentState) -> dict:
        result = _normalize_tool_messages(tool_node.invoke(state))
        result["tool_budget_exhausted"] = (
            state.get("tool_rounds", 0) >= max_rounds
        )
        return result

    async def atools_node(state: OSAgentState) -> dict:
        result = _normalize_tool_messages(await tool_node.ainvoke(state))
        result["tool_budget_exhausted"] = (
            state.get("tool_rounds", 0) >= max_rounds
        )
        return result

    def synthesize_node(state: OSAgentState) -> dict:
        evidence, empty_result = _prepare_synthesis_inputs(state)
        if empty_result is not None:
            return empty_result

        draft = invoke_with_rate_limit_cooldown(
            _structured_models(),
            _synthesis_messages(state, evidence),
            fallback_exceptions=_SYNTHESIS_FALLBACK_EXCEPTIONS,
        )

        return {
            "result": _build_result(
                alert=state["alert"],
                source_ip=state["source_ip"],
                host=state["host"],
                evidence=evidence,
                draft=draft,
                tool_budget_exhausted=state.get(
                    "tool_budget_exhausted", False
                ),
            )
        }

    async def asynthesize_node(state: OSAgentState) -> dict:
        evidence, empty_result = _prepare_synthesis_inputs(state)
        if empty_result is not None:
            return empty_result

        draft = await ainvoke_with_rate_limit_cooldown(
            _structured_models(),
            _synthesis_messages(state, evidence),
            fallback_exceptions=_SYNTHESIS_FALLBACK_EXCEPTIONS,
        )

        return {
            "result": _build_result(
                alert=state["alert"],
                source_ip=state["source_ip"],
                host=state["host"],
                evidence=evidence,
                draft=draft,
                tool_budget_exhausted=state.get(
                    "tool_budget_exhausted", False
                ),
            )
        }

    def route_after_investigate(state: OSAgentState) -> str:
        last_message = state["messages"][-1]

        if (
            getattr(last_message, "tool_calls", None)
            and state.get("tool_rounds", 0) <= max_rounds
        ):
            return "tools_node"

        return "synthesize_node"

    def route_after_tools(state: OSAgentState) -> str:
        if state.get("tool_rounds", 0) >= max_rounds:
            return "synthesize_node"

        return "investigate_node"

    graph_builder = StateGraph(OSAgentState)

    if use_async:
        graph_builder.add_node("investigate_node", ainvestigate_node)
        graph_builder.add_node("tools_node", atools_node)
        graph_builder.add_node("synthesize_node", asynthesize_node)
    else:
        graph_builder.add_node("investigate_node", investigate_node)
        graph_builder.add_node("tools_node", tools_node)
        graph_builder.add_node("synthesize_node", synthesize_node)

    graph_builder.add_edge(START, "investigate_node")
    graph_builder.add_conditional_edges(
        "investigate_node",
        route_after_investigate,
        {
            "tools_node": "tools_node",
            "synthesize_node": "synthesize_node",
        },
    )
    graph_builder.add_conditional_edges(
        "tools_node",
        route_after_tools,
        {
            "investigate_node": "investigate_node",
            "synthesize_node": "synthesize_node",
        },
    )
    graph_builder.add_edge("synthesize_node", END)

    return graph_builder.compile()


def _result_from_state(
    final_state: dict,
) -> InvestigationResultSchema:
    result = final_state.get("result")

    if result is None:
        raise RuntimeError(
            "OS investigation completed without a result"
        )

    return result


def _build_missing_target_scope_result(
    alert: AlertSchema,
    source_ip: str,
) -> InvestigationResultSchema:
    result = _build_no_evidence_result(
        alert=alert,
        source_ip=source_ip,
        host=None,
    )
    result.details["missing_evidence"] = [
        (
            "Both alert.target.asset and alert.target.ip are missing, so "
            "host telemetry queries were denied to prevent cross-host data "
            "exposure."
        ),
        *result.details["missing_evidence"],
    ]
    return result


def investigate_os_event(
    alert: AlertSchema,
    repository: OSLogRepository | None = None,
    *,
    llm=None,
) -> InvestigationResultSchema:
    """Investigate a Linux host alert with a LangGraph workflow."""

    scope = scope_from_alert(alert)
    if scope.deny_all:
        return _build_missing_target_scope_result(
            alert=alert,
            source_ip=str(alert.source.ip),
        )

    source_ip, scope, tools, models, max_rounds = (
        _prepare_investigation(alert, repository, llm)
    )

    graph = _build_os_graph(
        alert=alert,
        source_ip=source_ip,
        host=scope.default_host,
        tools=tools,
        models=models,
        max_rounds=max_rounds,
    )

    final_state = graph.invoke(
        _initial_state(alert, source_ip, scope.default_host),
        config={
            "recursion_limit": (max_rounds * 2) + 5,
        },
    )

    return _result_from_state(final_state)


async def ainvestigate_os_event(
    alert: AlertSchema,
    repository: OSLogRepository | None = None,
    *,
    llm=None,
) -> InvestigationResultSchema:
    """Async variant of ``investigate_os_event``."""

    scope = scope_from_alert(alert)
    if scope.deny_all:
        return _build_missing_target_scope_result(
            alert=alert,
            source_ip=str(alert.source.ip),
        )

    source_ip, scope, tools, models, max_rounds = (
        _prepare_investigation(alert, repository, llm)
    )

    graph = _build_os_graph(
        alert=alert,
        source_ip=source_ip,
        host=scope.default_host,
        tools=tools,
        models=models,
        max_rounds=max_rounds,
        use_async=True,
    )

    final_state = await graph.ainvoke(
        _initial_state(alert, source_ip, scope.default_host),
        config={
            "recursion_limit": (max_rounds * 2) + 5,
        },
    )

    return _result_from_state(final_state)
