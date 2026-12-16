"""Configurable historical search and temporal window helpers."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import re
from typing import Any

from pydantic import BaseModel, Field

from app.modules.correlation.repositories.base import FindingsRepository
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.reports import SearchExecutionRecord

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)


def parse_duration_seconds(raw: str | int | None, default_seconds: int) -> int:
    """Parse duration like '2h', '120m', '7200', or integer seconds."""
    if raw is None:
        return default_seconds
    if isinstance(raw, int) and not isinstance(raw, bool):
        return max(1, raw)
    text = str(raw).strip()
    if not text:
        return default_seconds
    match = _DURATION_RE.match(text)
    if not match:
        return default_seconds
    amount = int(match.group(1))
    unit = match.group(2).lower()
    multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return max(1, amount * multiplier)


def _read_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(1, val)


class CorrelationSearchConfig(BaseModel):
    """Configurable temporal lookback and search limits."""

    default_lookback_seconds: int = Field(default=7200, ge=1)  # 2 hours
    max_lookback_seconds: int = Field(default=86400, ge=1)  # 24 hours
    search_limit: int = Field(default=50, ge=1, le=500)
    clock_skew_seconds: int = Field(default=300, ge=0)  # 5 minutes
    max_search_rounds: int = Field(default=3, ge=1, le=10)

    @classmethod
    def from_env(cls) -> CorrelationSearchConfig:
        default_lb = parse_duration_seconds(
            os.getenv("CORRELATION_DEFAULT_LOOKBACK"), 7200
        )
        max_lb = parse_duration_seconds(
            os.getenv("CORRELATION_MAX_LOOKBACK"), 86400
        )
        if max_lb < default_lb:
            max_lb = default_lb
        return cls(
            default_lookback_seconds=default_lb,
            max_lookback_seconds=max_lb,
            search_limit=_read_int_env("CORRELATION_SEARCH_LIMIT", 50),
            clock_skew_seconds=_read_int_env("CORRELATION_CLOCK_SKEW_SECONDS", 300),
            max_search_rounds=_read_int_env("CORRELATION_MAX_SEARCH_ROUNDS", 3),
        )


def resolve_anchor_time(findings: list[NormalizedFinding]) -> tuple[datetime, bool]:
    """Select the earliest event_time across findings, flagging if missing."""
    event_times = [
        f.event_time.astimezone(timezone.utc)
        for f in findings
        if f.event_time is not None
    ]
    if event_times:
        return min(event_times), False

    ingestion_times = [
        f.ingestion_time.astimezone(timezone.utc)
        for f in findings
        if f.ingestion_time is not None
    ]
    if ingestion_times:
        return min(ingestion_times), True
    return datetime.now(timezone.utc), True


class HistoricalSearchService:
    """Executes bounded historical lookups without making correlation decisions."""

    def __init__(
        self,
        repository: FindingsRepository,
        config: CorrelationSearchConfig | None = None,
    ) -> None:
        self.repository = repository
        self.config = config or CorrelationSearchConfig.from_env()
        self.seen_queries: set[tuple[Any, ...]] = set()
        self.search_history: list[SearchExecutionRecord] = []

    def compute_window(
        self,
        anchor_time: datetime,
        requested_lookback_seconds: int | None = None,
    ) -> tuple[datetime, datetime, int, bool]:
        """Compute [start, end] around event_time supporting late/out-of-order events."""
        anchor_utc = (
            anchor_time.replace(tzinfo=timezone.utc)
            if anchor_time.tzinfo is None or anchor_time.utcoffset() is None
            else anchor_time.astimezone(timezone.utc)
        )
        raw_lookback = (
            requested_lookback_seconds
            if requested_lookback_seconds is not None and requested_lookback_seconds > 0
            else self.config.default_lookback_seconds
        )
        clamped = raw_lookback > self.config.max_lookback_seconds
        effective_lookback = min(raw_lookback, self.config.max_lookback_seconds)

        window_start = anchor_utc - timedelta(seconds=effective_lookback)
        # Include lookback forward window too so out-of-order earlier events match later stored ones,
        # plus explicit clock-skew tolerance.
        forward_seconds = max(effective_lookback, self.config.clock_skew_seconds)
        window_end = anchor_utc + timedelta(seconds=forward_seconds)
        return window_start, window_end, effective_lookback, clamped

    async def execute_search(
        self,
        *,
        round_number: int,
        anchor_time: datetime,
        justification: str,
        requested_lookback_seconds: int | None = None,
        entities: list[str] | None = None,
        exclude_finding_ids: set[str] | None = None,
        limit: int | None = None,
        entity_filter_only: bool = False,
        search_mode: str = "historical",
    ) -> tuple[list[NormalizedFinding], list[IncidentRecord], SearchExecutionRecord | None]:
        """Query repository within bounded window; returns (findings, incidents, audit_record)."""
        if (
            round_number < 0
            or round_number >= self.config.max_search_rounds
            or len(self.search_history) >= self.config.max_search_rounds
        ):
            return [], [], None

        window_start, window_end, effective_lookback, clamped = self.compute_window(
            anchor_time, requested_lookback_seconds
        )
        effective_limit = (
            min(max(1, limit), self.config.search_limit)
            if limit is not None
            else self.config.search_limit
        )
        norm_entities = sorted(
            {e.strip().lower() for e in (entities or []) if isinstance(e, str) and e.strip()}
        )
        excluded = set(exclude_finding_ids or set())
        query_key = (
            search_mode,
            window_start.isoformat(),
            window_end.isoformat(),
            tuple(norm_entities),
            effective_limit,
            entity_filter_only,
            tuple(sorted(excluded)),
        )
        if query_key in self.seen_queries:
            return [], [], None
        self.seen_queries.add(query_key)

        query_limit = min(500, effective_limit + len(excluded))
        if entity_filter_only:
            raw_findings = await self.repository.search_previous_findings(
                start_time=window_start,
                end_time=window_end,
                entities=norm_entities or None,
                limit=query_limit,
            )
            findings = [f for f in raw_findings if f.finding_id not in excluded][
                :effective_limit
            ]
        else:
            # Search across the time window (unfiltered by entity first so indirect links aren't missed,
            # and if entities are specified on an expanded search, merge entity matches with window matches).
            window_findings = await self.repository.search_historical_findings(
                start_time=window_start,
                end_time=window_end,
                entities=None,
                limit=query_limit,
            )
            by_id = {
                f.finding_id: f for f in window_findings if f.finding_id not in excluded
            }
            if norm_entities:
                entity_findings = await self.repository.search_historical_findings(
                    start_time=window_start,
                    end_time=window_end,
                    entities=norm_entities,
                    limit=query_limit,
                )
                for ef in entity_findings:
                    if ef.finding_id not in excluded:
                        by_id[ef.finding_id] = ef
            findings = list(by_id.values())[:effective_limit]

        if entity_filter_only and norm_entities:
            raw_incidents = await self.repository.search_incidents(
                start_time=window_start,
                end_time=window_end,
                entities=norm_entities,
                limit=effective_limit,
            )
        else:
            raw_incidents = await self.repository.search_incidents(
                start_time=window_start,
                end_time=window_end,
                entities=None,
                limit=effective_limit,
            )
            if norm_entities:
                entity_incidents = await self.repository.search_incidents(
                    start_time=window_start,
                    end_time=window_end,
                    entities=norm_entities,
                    limit=effective_limit,
                )
                inc_by_id = {inc.incident_id: inc for inc in raw_incidents}
                for e_inc in entity_incidents:
                    inc_by_id[e_inc.incident_id] = e_inc
                raw_incidents = list(inc_by_id.values())

        # Merged incidents must not be treated as ordinary active candidates.
        incidents = list(raw_incidents)[
            :effective_limit
        ]

        record = SearchExecutionRecord(
            round_number=round_number,
            window_start=window_start,
            window_end=window_end,
            lookback_seconds=effective_lookback,
            justification=justification.strip() or "Initial default lookback search",
            candidate_findings_count=len(findings),
            candidate_incidents_count=len(incidents),
            clamped_to_max=clamped,
        )
        self.search_history.append(record)
        return findings, incidents, record

    async def execute_previous_search(
        self,
        *,
        anchor_time: datetime,
        justification: str = "Default lookback candidate search",
        entities: list[str] | None = None,
        exclude_finding_ids: set[str] | None = None,
        limit: int | None = None,
    ) -> tuple[list[NormalizedFinding], list[IncidentRecord], SearchExecutionRecord | None]:
        """Execute a bounded default-window search using centralized search policies."""
        return await self.execute_search(
            round_number=len(self.search_history),
            anchor_time=anchor_time,
            justification=justification,
            requested_lookback_seconds=None,
            entities=entities,
            exclude_finding_ids=exclude_finding_ids,
            limit=limit,
            entity_filter_only=bool(entities),
            search_mode="previous",
        )
