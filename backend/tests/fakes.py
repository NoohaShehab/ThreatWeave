"""Shared in-memory fakes for backend tests (no database required)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app.modules.auth.security import hash_password
from app.modules.users.repository import UserRow
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.auth import UserView
from app.schemas.dashboard import AlertRow, AlertTotals, ReportPayload
from app.schemas.incidents import IncidentDetail, IncidentSummary
from app.schemas.queue import InvestigationRecord


_TEST_HASH = hash_password("password123")


def make_alert(
    alert_id: str = "ALT-1",
    *,
    alert_type: str = "ssh_bruteforce",
    severity: str = "high",
    source_ip: str = "10.0.0.5",
    target_asset: str | None = "web-01",
) -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id="rule-1",
        rule_type="sigma",
        alert_type=alert_type,
        severity=severity,
        timestamp=datetime.now(timezone.utc),
        source=Source(ip=source_ip),
        target=Target(asset=target_asset),
        evidence=[],
        details={},
    )


def make_user_row(
    username: str = "analyst1",
    *,
    password: str = "password123",
    role: str = "soc_analyst",
    status: str = "active",
    full_name: str | None = None,
) -> UserRow:
    return UserRow(
        id=str(uuid4()),
        username=username,
        password_hash=hash_password(password) if password != "password123" else _TEST_HASH,
        full_name=full_name or username.title(),
        role=role,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def make_user_view(
    username: str = "admin1",
    *,
    role: str = "admin",
    status: str = "active",
) -> UserView:
    return UserView(
        id=str(uuid4()),
        username=username,
        full_name=username.title(),
        role=role,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


class FakeUserRepository:
    """In-memory replacement for UserRepository."""

    def __init__(self) -> None:
        self.users: dict[str, UserRow] = {}

    def add(self, row: UserRow) -> UserRow:
        self.users[row.id] = row
        return row

    def add_user(self, username: str = "analyst1", **kwargs: Any) -> UserRow:
        return self.add(make_user_row(username, **kwargs))

    async def get_by_username(self, username: str) -> UserRow | None:
        for row in self.users.values():
            if row.username == username:
                return row
        return None

    async def get_by_id(self, user_id: str) -> UserRow | None:
        return self.users.get(user_id)

    async def create(
        self,
        *,
        full_name: str,
        username: str,
        password_hash: str,
        role: str,
    ) -> UserRow:
        row = UserRow(
            id=str(uuid4()),
            username=username,
            password_hash=password_hash,
            full_name=full_name,
            role=role,
            status="active",
            created_at=datetime.now(timezone.utc),
        )
        self.users[row.id] = row
        return row

    async def create_if_absent(
        self,
        *,
        full_name: str,
        username: str,
        password_hash: str,
        role: str = "admin",
    ) -> bool:
        if await self.get_by_username(username) is not None:
            return False
        await self.create(
            full_name=full_name,
            username=username,
            password_hash=password_hash,
            role=role,
        )
        return True

    async def list_all(self) -> list[UserRow]:
        return list(self.users.values())

    async def update_status(self, user_id: str, new_status: str) -> UserRow | None:
        row = self.users.get(user_id)
        if row is None:
            return None
        updated = UserRow(
            id=row.id,
            username=row.username,
            password_hash=row.password_hash,
            full_name=row.full_name,
            role=row.role,
            status=new_status,
            created_at=row.created_at,
        )
        self.users[user_id] = updated
        return updated

    async def delete(self, user_id: str) -> bool:
        return self.users.pop(user_id, None) is not None

    async def count_active_admins(self, excluding_id: str | None = None) -> int:
        return sum(
            1
            for row in self.users.values()
            if row.role == "admin"
            and row.status == "active"
            and row.id != excluding_id
        )


class FakePersistenceRepository:
    """In-memory replacement for PersistenceRepository."""

    def __init__(
        self,
        *,
        alerts: list[AlertRow] | None = None,
        totals: AlertTotals | None = None,
        investigations: list[InvestigationRecord] | None = None,
        incidents: list[IncidentDetail] | None = None,
        report: ReportPayload | None = None,
        status: str = "completed",
        duplicate_count: int = 2,
    ) -> None:
        self.alerts = alerts or []
        self.totals = totals or AlertTotals(
            alerts=len(self.alerts),
            duplicates_collapsed=0,
            in_progress=0,
            completed=0,
            failed=0,
        )
        self.investigations = investigations or []
        self.incidents: dict[str, IncidentDetail] = {
            inc.incident_id: inc for inc in (incidents or [])
        }
        self.report = report
        self.status = status
        self.duplicate_count = duplicate_count
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def _record(self, name: str, *args: Any, **kwargs: Any) -> None:
        self.calls.append((name, args, kwargs))

    def call_names(self) -> list[str]:
        return [name for name, _, _ in self.calls]

    async def create_alert_with_investigation(self, alert, **kwargs):
        self._record("create_alert_with_investigation", alert, **kwargs)
        return kwargs.get("investigation_id")

    async def increment_duplicate(self, investigation_id, alert_id, **kwargs):
        self._record("increment_duplicate", investigation_id, alert_id, **kwargs)
        return self.duplicate_count

    async def update_investigation_status(self, investigation_id, status, **kwargs):
        self._record(
            "update_investigation_status", investigation_id, status, **kwargs
        )

    async def upsert_report(self, investigation_id, status, report):
        self._record("upsert_report", investigation_id, status, report)

    async def finish_investigation(
        self, investigation_id, status, report, **kwargs
    ):
        self._record(
            "finish_investigation", investigation_id, status, report, **kwargs
        )

    async def list_alerts(
        self,
        page: int,
        page_size: int,
        *,
        severity: str | None = None,
        alert_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        search: str | None = None,
    ):
        self._record("list_alerts", page, page_size)
        filtered = list(self.alerts)
        if severity and severity.lower() != "all":
            filtered = [
                row
                for row in filtered
                if row.severity.lower() == severity.lower()
            ]
        if alert_type:
            needle = alert_type.lower()
            filtered = [
                row for row in filtered if needle in row.alert_type.lower()
            ]
        if start_time is not None:
            filtered = [
                row for row in filtered if row.event_timestamp >= start_time
            ]
        if end_time is not None:
            filtered = [
                row for row in filtered if row.event_timestamp <= end_time
            ]
        if search:
            q = search.lower()
            filtered = [
                row
                for row in filtered
                if q in row.alert_id.lower()
                or q in row.alert_type.lower()
                or q in row.source_ip.lower()
                or q in (row.target or "").lower()
            ]
        start = (page - 1) * page_size
        return filtered[start : start + page_size], len(filtered)

    async def get_alert_enrichments(self, alert_ids: list[str]):
        self._record("get_alert_enrichments", alert_ids)
        wanted = set(alert_ids)
        return {
            row.alert_id: {
                "duplicate_count": row.duplicate_count,
                "investigation_id": row.investigation_id,
                "status": row.status,
                "confidence": row.confidence,
            }
            for row in self.alerts
            if row.alert_id in wanted
        }

    async def list_incidents(
        self,
        page: int,
        page_size: int,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ):
        self._record("list_incidents", page, page_size)
        records = list(self.incidents.values())
        if status and status.lower() != "all":
            records = [
                inc for inc in records if inc.status.upper() == status.upper()
            ]
        if severity and severity.lower() != "all":
            records = [
                inc
                for inc in records
                if inc.severity.upper() == severity.upper()
            ]
        if search:
            q = search.lower()
            records = [
                inc
                for inc in records
                if q in inc.incident_id.lower()
                or q in inc.title.lower()
                or q in inc.summary.lower()
                or any(q in aid.lower() for aid in inc.alert_ids)
            ]
        records.sort(key=lambda inc: (inc.updated_at, inc.incident_id), reverse=True)
        start = (page - 1) * page_size
        summaries = [
            IncidentSummary.model_validate(inc.model_dump())
            for inc in records[start : start + page_size]
        ]
        return summaries, len(records)

    async def get_incident(self, incident_id: str):
        self._record("get_incident", incident_id)
        return self.incidents.get(incident_id)

    async def update_incident_status(
        self,
        incident_id: str,
        new_status: str,
        *,
        actor_username: str,
        reason: str | None = None,
    ):
        self._record(
            "update_incident_status",
            incident_id,
            new_status,
            actor_username=actor_username,
            reason=reason,
        )
        existing = self.incidents.get(incident_id)
        if existing is None:
            return None
        now = datetime.now(timezone.utc)
        audit = [
            *existing.audit_history,
            {
                "timestamp": now.isoformat(),
                "action": "CLOSED" if new_status == "CLOSED" else "UPDATED",
                "reason": reason
                or f"Status changed from {existing.status} to {new_status} by {actor_username}.",
                "details": {
                    "previous_status": existing.status,
                    "new_status": new_status,
                    "updated_by": actor_username,
                },
            },
        ]
        updated = existing.model_copy(
            update={
                "status": new_status,
                "updated_at": now,
                "audit_history": audit,
            }
        )
        self.incidents[incident_id] = updated
        return updated

    async def alert_totals(self):
        self._record("alert_totals")
        return self.totals

    async def list_investigations(self, page: int, page_size: int):
        self._record("list_investigations", page, page_size)
        start = (page - 1) * page_size
        return (
            self.investigations[start : start + page_size],
            len(self.investigations),
        )

    async def get_investigation(self, investigation_id: str):
        self._record("get_investigation", investigation_id)
        for record in self.investigations:
            if record.investigation_id == investigation_id:
                return record
        return None

    async def get_investigation_status(self, investigation_id: str):
        self._record("get_investigation_status", investigation_id)
        if any(
            record.investigation_id == investigation_id
            for record in self.investigations
        ):
            return self.status
        return None

    async def get_report(self, investigation_id: str):
        self._record("get_report", investigation_id)
        return self.report


class FakeArqPool:
    """Minimal ARQ pool stand-in that records enqueued jobs."""

    def __init__(self, redis=None) -> None:
        self.redis = redis
        self.enqueued: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.fail = False

    async def enqueue_job(self, function_name: str, *args: Any, **kwargs: Any):
        if self.fail:
            raise RuntimeError("enqueue failed")
        self.enqueued.append((function_name, args, kwargs))
        return {"job_id": kwargs.get("_job_id", "job-1")}
