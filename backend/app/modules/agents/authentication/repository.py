"""Read-only authentication log repository.

The repository boundary is intentionally small so the mock implementation can
be replaced with an Elasticsearch-backed implementation later without changing
the LangGraph agent or its tools.
"""

from __future__ import annotations

from datetime import datetime
from ipaddress import ip_address
from typing import Protocol

from app.modules.agents.authentication.mock_logs import MOCK_AUTH_LOGS


POST_LOGIN_EVENT_TYPES = frozenset(
    {
        "session_opened",
        "sudo_command",
    }
)

AUTH_EVENT_FIELDS = (
    "event_id",
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "raw_message",
)


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _select_fields(event: dict) -> dict:
    return {
        field: event[field]
        for field in AUTH_EVENT_FIELDS
    }


class AuthLogRepository(Protocol):
    """Contract for authentication log data access."""

    def get_auth_events_by_ip(self, source_ip: str) -> list[dict]:
        ...

    def get_post_login_activity(self, source_ip: str) -> list[dict]:
        ...


class MockAuthLogRepository:
    """Read-only repository backed by the in-memory mock log data."""

    def __init__(self, logs: list[dict] | None = None):
        self._logs = logs if logs is not None else MOCK_AUTH_LOGS

    def get_auth_events_by_ip(self, source_ip: str) -> list[dict]:
        ip_address(source_ip)

        events = [
            _select_fields(event)
            for event in self._logs
            if event["source_ip"] == source_ip
        ]

        return sorted(
            events,
            key=lambda event: _parse_timestamp(event["timestamp"]),
        )

    def get_post_login_activity(self, source_ip: str) -> list[dict]:
        ip_address(source_ip)

        events = self.get_auth_events_by_ip(source_ip)

        accepted_times: dict[str, datetime] = {}

        for event in events:
            if event["event_type"] != "accepted_password":
                continue

            username = event["username"]
            accepted_at = _parse_timestamp(event["timestamp"])

            previous = accepted_times.get(username)

            if previous is None or accepted_at < previous:
                accepted_times[username] = accepted_at

        if not accepted_times:
            return []

        post_login_events = []

        for event in events:
            if event["event_type"] not in POST_LOGIN_EVENT_TYPES:
                continue

            accepted_at = accepted_times.get(event["username"])

            if accepted_at is None:
                continue

            if _parse_timestamp(event["timestamp"]) >= accepted_at:
                post_login_events.append(event)

        return sorted(
            post_login_events,
            key=lambda event: _parse_timestamp(event["timestamp"]),
        )
