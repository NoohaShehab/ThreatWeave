"""Validate Network Agent scenarios using bounded real Elasticsearch data."""

import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from io import TextIOBase
import logging
import math
import os
import re
import sys
import time
from unittest.mock import patch

from langchain_core.messages import AIMessage

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)
from app.modules.agents.network.agent import investigate_network
from app.modules.agents.network.elastic_repository import (
    ElasticNetworkRepository,
    normalize_connection,
)
from app.modules.agents.network.llm import build_network_llm
from app.modules.agents.network.report import (
    EvidenceFinding,
    NetworkDraft,
    build_network_report as real_build_network_report,
    contains_unsupported_numerical_claim,
)
from app.modules.agents.network.tools import NetworkTools
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema


SCENARIOS = (
    "port_scan",
    "host_scan",
    "suspicious_connections",
    "unusual_traffic",
    "possible_exfiltration",
    "lateral_movement",
    "normal_traffic",
)

TOOL_PLANS = {
    "port_scan": (
        "search_network_connections",
        "get_port_statistics",
        "get_connection_statistics",
    ),
    "host_scan": (
        "search_source_connections",
        "get_host_statistics",
    ),
    "suspicious_connections": (
        "search_network_connections",
        "get_connection_statistics",
    ),
    "unusual_traffic": (
        "get_traffic_rate_statistics",
        "search_source_connections",
    ),
    "possible_exfiltration": (
        "get_outbound_byte_statistics",
        "search_source_connections",
    ),
    "lateral_movement": (
        "get_internal_lateral_statistics",
    ),
    "normal_traffic": (
        "search_source_connections",
    ),
}

PAGE_SIZE = 1_000
DISCOVERY_MAX_RESULTS = 20_000
DISCOVERY_MAX_PAGES = 20
DISCOVERY_WINDOWS = (
    timedelta(hours=4),
    timedelta(hours=2),
    timedelta(hours=1),
    timedelta(minutes=30),
    timedelta(minutes=15),
)


def progress(message):
    print(message, flush=True, file=sys.__stdout__)


def safe_error_category(exc):
    chain = []
    current = exc
    while current is not None and current not in chain:
        chain.append(current)
        current = current.__cause__ or current.__context__
    text = " ".join(
        f"{type(error).__name__} {error}".lower()
        for error in chain
    )
    if any(marker in text for marker in (
        "rate limit",
        "too many requests",
        "http 429",
        "status code 429",
    )):
        return "rate-limit error"
    if any(marker in text for marker in (
        "token limit",
        "too many tokens",
        "maximum context",
        "context length",
        "max_tokens",
    )):
        return "token-limit error"
    if any(marker in text for marker in (
        "timed out",
        "timeout",
        "deadline exceeded",
    )):
        return "timeout error"
    if any(marker in text for marker in (
        "authentication",
        "api key",
        "unauthorized",
        "http 401",
        "status code 401",
        "http 403",
        "status code 403",
        "forbidden",
    )):
        return "authentication/authorization error"
    return type(exc).__name__


class ProgressLLM:
    """Report call timing without exposing prompts, responses, or telemetry."""

    def __init__(self, model, scenario, stage, state=None):
        self.model = model
        self.scenario = scenario
        self.stage = stage
        self.state = state if state is not None else {"calls": 0}

    def bind_tools(self, *args, **kwargs):
        return ProgressLLM(
            self.model.bind_tools(*args, **kwargs),
            self.scenario,
            self.stage,
            self.state,
        )

    def with_structured_output(self, *args, **kwargs):
        return ProgressLLM(
            self.model.with_structured_output(*args, **kwargs),
            self.scenario,
            self.stage,
            self.state,
        )

    def invoke(self, *args, **kwargs):
        self.state["calls"] += 1
        call_number = self.state["calls"]
        label = f"{self.scenario}: {self.stage} request {call_number}"
        if self.stage == "report LLM" and call_number > 1:
            label += " (retry)"
        started = time.perf_counter()
        progress(f"{label} started")
        try:
            response = self.model.invoke(*args, **kwargs)
        except Exception as exc:
            progress(
                f"{label} failed after {time.perf_counter() - started:.2f}s "
                f"({safe_error_category(exc)})"
            )
            raise
        progress(
            f"{label} completed in {time.perf_counter() - started:.2f}s"
        )
        return response


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def is_internal(address, networks):
    parsed = ip_address(address)
    return any(parsed in network for network in networks)


def load_internal_networks():
    configured = os.getenv(
        "NETWORK_INTERNAL_CIDR",
        "192.168.1.0/24",
    )
    entries = [entry.strip() for entry in configured.split(",")]
    if not entries or any(not entry for entry in entries):
        raise ValueError("Internal network configuration is incomplete")
    return configured, tuple(
        ip_network(entry, strict=False) for entry in entries
    )


def query_for_latest_connection():
    return {
        "size": 1,
        "track_total_hits": True,
        "sort": [{"@timestamp": "desc"}],
        "_source": ["@timestamp", "source.ip", "destination.ip"],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"log_source.keyword": "zeek"}},
                    {"term": {"event.dataset.keyword": "zeek.connection"}},
                    {"exists": {"field": "source.ip"}},
                    {"exists": {"field": "destination.ip"}},
                ]
            }
        },
    }


def query_for_discovery(start_time, end_time):
    return {
        "size": PAGE_SIZE,
        "track_total_hits": True,
        "sort": [{"@timestamp": "asc"}],
        "_source": [
            "@timestamp",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.transport",
            "network.protocol",
            "zeek.session_id",
            "zeek.connection.*",
        ],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"log_source.keyword": "zeek"}},
                    {"term": {"event.dataset.keyword": "zeek.connection"}},
                    {"exists": {"field": "source.ip"}},
                    {"exists": {"field": "destination.ip"}},
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start_time.isoformat(),
                                "lt": end_time.isoformat(),
                            }
                        }
                    },
                ]
            }
        },
    }


def discover_real_documents(client):
    started = time.perf_counter()
    progress("Elasticsearch: retrieving latest Zeek connection timestamp")
    latest = client.search(query_for_latest_connection())
    latest_hits = latest.get("hits", {}).get("hits", [])
    if not latest_hits:
        raise RuntimeError("No matching Zeek connection documents")
    progress(
        "Elasticsearch: latest timestamp retrieved in "
        f"{time.perf_counter() - started:.2f}s"
    )

    latest_source = latest_hits[0].get("_source") or {}
    latest_time = parse_timestamp(latest_source.get("@timestamp"))
    end_time = latest_time + timedelta(milliseconds=1)

    last_error = None
    for attempt, window in enumerate(DISCOVERY_WINDOWS, start=1):
        start_time = end_time - window
        attempt_started = time.perf_counter()
        progress(
            f"Elasticsearch: bounded discovery window "
            f"{attempt}/{len(DISCOVERY_WINDOWS)} started"
        )
        try:
            response = client.search_all(
                query_for_discovery(start_time, end_time),
                page_size=PAGE_SIZE,
                max_results=DISCOVERY_MAX_RESULTS,
                max_pages=DISCOVERY_MAX_PAGES,
            )
        except ElasticsearchClientError as exc:
            last_error = exc
            message = str(exc)
            if (
                "exceed max_results" in message
                or "exceeded max_pages" in message
            ):
                progress(
                    f"Elasticsearch: discovery window {attempt} exceeded "
                    "the configured result/page bound; narrowing the window"
                )
                continue
            raise
        progress(
            f"Elasticsearch: discovery window {attempt} completed in "
            f"{time.perf_counter() - attempt_started:.2f}s"
        )

        hit_data = response.get("hits", {})
        total = hit_data.get("total")
        hits = hit_data.get("hits")
        if (
            not isinstance(total, dict)
            or total.get("relation") != "eq"
            or isinstance(total.get("value"), bool)
            or not isinstance(total.get("value"), int)
            or not isinstance(hits, list)
            or total["value"] != len(hits)
        ):
            raise RuntimeError("Discovery response was incomplete")
        if hits:
            progress(
                f"Elasticsearch: retrieved {len(hits)} bounded documents"
            )
            return hits, start_time, end_time, window
        progress(
            f"Elasticsearch: discovery window {attempt} had no matches; "
            "trying the next bounded window"
        )

    if last_error is not None:
        raise last_error
    raise RuntimeError("No matching Zeek logs in bounded discovery windows")


def validate_discovered_hits(hits):
    normalized = []
    counters = Counter()
    document_keys = set()

    for hit in hits:
        if not isinstance(hit, dict):
            counters["normalization_failed"] += 1
            continue
        document_id = hit.get("_id")
        index_name = hit.get("_index")
        if isinstance(document_id, str) and isinstance(index_name, str):
            document_keys.add((index_name, document_id))

        try:
            event = normalize_connection(hit)
        except (TypeError, AttributeError, ValueError):
            counters["normalization_failed"] += 1
            continue

        required = (
            event.get("event_id"),
            event.get("timestamp"),
            event.get("source_ip"),
            event.get("destination_ip"),
            event.get("destination_port"),
        )
        if any(value is None for value in required):
            counters["missing_required_fields"] += 1
            continue
        if not isinstance(event["event_id"], str) or not event["event_id"].strip():
            counters["invalid_event_id"] += 1
            continue
        try:
            parse_timestamp(event["timestamp"])
            ip_address(event["source_ip"])
            ip_address(event["destination_ip"])
        except (TypeError, ValueError):
            counters["invalid_record"] += 1
            continue
        port = event["destination_port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            counters["invalid_destination_port"] += 1
            continue
        if "orig_bytes" in event and (
            isinstance(event["orig_bytes"], bool)
            or not isinstance(event["orig_bytes"], int)
            or event["orig_bytes"] < 0
        ):
            counters["invalid_orig_bytes"] += 1
            continue

        normalized.append(event)

    normalized.sort(key=lambda event: parse_timestamp(event["timestamp"]))
    deduplicated = []
    seen = {}
    for event in normalized:
        event_id = event["event_id"]
        canonical = (
            event["timestamp"],
            event["source_ip"],
            event["destination_ip"],
            event["destination_port"],
            event.get("protocol"),
            event.get("connection_state"),
            event.get("orig_bytes"),
        )
        previous = seen.get(event_id)
        if previous is not None:
            counters["duplicates_removed"] += 1
            if previous != canonical:
                counters["duplicate_id_conflicts"] += 1
            continue
        seen[event_id] = canonical
        deduplicated.append(event)

    return deduplicated, counters, document_keys


def select_in_time_range(events, start_time, end_time):
    return [
        event
        for event in events
        if start_time <= parse_timestamp(event["timestamp"]) < end_time
    ]


def investigation_window(alert_type, alert_time):
    if alert_type in (
        "unusual_traffic",
        "possible_exfiltration",
        "normal_traffic",
    ):
        return alert_time - timedelta(minutes=5), alert_time
    return (
        alert_time - timedelta(minutes=5),
        alert_time + timedelta(minutes=5),
    )


def sample_events(events, max_samples=64):
    if len(events) <= max_samples:
        return events
    last_index = len(events) - 1
    positions = {
        round(index * last_index / (max_samples - 1))
        for index in range(max_samples)
    }
    return [events[index] for index in sorted(positions)]


def candidate_from_pair(events, discovery_start, score_function):
    pairs = defaultdict(list)
    for event in events:
        pairs[(event["source_ip"], event["destination_ip"])].append(event)

    best = None
    best_score = None
    for (source_ip, destination_ip), pair_events in pairs.items():
        pair_events.sort(key=lambda item: parse_timestamp(item["timestamp"]))
        for anchor in sample_events(pair_events):
            alert_time = parse_timestamp(anchor["timestamp"]) + timedelta(seconds=1)
            start_time, end_time = investigation_window("port_scan", alert_time)
            if start_time < discovery_start:
                continue
            matching = select_in_time_range(pair_events, start_time, end_time)
            if not matching:
                continue
            score = score_function(matching)
            if best_score is None or score > best_score:
                best_score = score
                best = {
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "timestamp": alert_time,
                }
    return best


def candidate_from_source(events, discovery_start, score_function):
    sources = defaultdict(list)
    for event in events:
        sources[event["source_ip"]].append(event)

    best = None
    best_score = None
    for source_ip, source_events in sources.items():
        source_events.sort(key=lambda item: parse_timestamp(item["timestamp"]))
        for anchor in sample_events(source_events):
            alert_time = parse_timestamp(anchor["timestamp"]) + timedelta(seconds=1)
            start_time, end_time = investigation_window("host_scan", alert_time)
            if start_time < discovery_start:
                continue
            matching = select_in_time_range(source_events, start_time, end_time)
            if not matching:
                continue
            score = score_function(matching)
            if best_score is None or score > best_score:
                best_score = score
                best = {
                    "source_ip": source_ip,
                    "destination_ip": matching[-1]["destination_ip"],
                    "timestamp": alert_time,
                }
    return best


def candidate_for_current_source(events, discovery_start, networks, mode):
    sources = defaultdict(list)
    for event in events:
        sources[event["source_ip"]].append(event)

    best = None
    best_score = None
    for source_ip, source_events in sources.items():
        source_events.sort(key=lambda item: parse_timestamp(item["timestamp"]))
        if mode in ("exfil", "lateral") and not is_internal(source_ip, networks):
            continue

        for anchor in sample_events(source_events):
            alert_time = parse_timestamp(anchor["timestamp"]) + timedelta(seconds=1)
            current_start = alert_time - timedelta(minutes=5)
            baseline_start = alert_time - timedelta(minutes=10)
            if baseline_start < discovery_start:
                continue
            current = select_in_time_range(
                source_events, current_start, alert_time
            )
            baseline = select_in_time_range(
                source_events, baseline_start, current_start
            )
            if mode == "exfil":
                current = [
                    event for event in current
                    if not is_internal(event["destination_ip"], networks)
                ]
                baseline = [
                    event for event in baseline
                    if not is_internal(event["destination_ip"], networks)
                ]
            elif mode == "lateral":
                current = [
                    event for event in current
                    if is_internal(event["destination_ip"], networks)
                    and event["destination_ip"] != source_ip
                    and event["destination_port"] in (445, 3389)
                    and str(event.get("protocol", "")).lower() == "tcp"
                ]

            if not current:
                continue
            score = (len(current), len(baseline))
            if best_score is None or score > best_score:
                best_score = score
                best = {
                    "source_ip": source_ip,
                    "destination_ip": current[-1]["destination_ip"],
                    "timestamp": alert_time,
                }
    return best


def fallback_internal_candidate(events, networks):
    candidates = [
        event for event in events
        if is_internal(event["source_ip"], networks)
    ]
    if not candidates:
        return None
    event = candidates[-1]
    return {
        "source_ip": event["source_ip"],
        "destination_ip": event["destination_ip"],
        "timestamp": parse_timestamp(event["timestamp"]) + timedelta(seconds=1),
    }


def discover_scenario_inputs(events, discovery_start, networks):
    pair_candidate = candidate_from_pair(
        events,
        discovery_start,
        lambda matches: (
            len({event["destination_port"] for event in matches}),
            len(matches),
        ),
    )
    suspicious_candidate = candidate_from_pair(
        events,
        discovery_start,
        lambda matches: (
            len({event.get("connection_state") for event in matches}),
            len({event["destination_port"] for event in matches}),
            len(matches),
        ),
    )
    normal_candidate = candidate_from_pair(
        events,
        discovery_start,
        lambda matches: (
            len(matches),
            len({event["destination_port"] for event in matches}),
        ),
    )
    host_candidate = candidate_from_source(
        events,
        discovery_start,
        lambda matches: (
            len({event["destination_ip"] for event in matches}),
            len(matches),
        ),
    )
    unusual_candidate = candidate_for_current_source(
        events, discovery_start, networks, "unusual"
    )
    exfil_candidate = candidate_for_current_source(
        events, discovery_start, networks, "exfil"
    ) or fallback_internal_candidate(events, networks)
    lateral_candidate = candidate_for_current_source(
        events, discovery_start, networks, "lateral"
    ) or fallback_internal_candidate(events, networks)

    fallback = normal_candidate or pair_candidate
    if fallback is None and events:
        event = events[-1]
        fallback = {
            "source_ip": event["source_ip"],
            "destination_ip": event["destination_ip"],
            "timestamp": parse_timestamp(event["timestamp"]) + timedelta(seconds=1),
        }

    return {
        "port_scan": pair_candidate or fallback,
        "host_scan": host_candidate or fallback,
        "suspicious_connections": suspicious_candidate or fallback,
        "unusual_traffic": unusual_candidate or fallback,
        "possible_exfiltration": exfil_candidate,
        "lateral_movement": lateral_candidate,
        "normal_traffic": normal_candidate or fallback,
    }


class SnapshotRepository:
    """Local-only view over validated Elasticsearch documents."""

    def __init__(self, events):
        self.events = events
        self.quality = {
            "malformed_records": 0,
            "duplicates_removed": 0,
            "duplicate_id_conflicts": 0,
            "issues": [],
        }

    def reset_data_quality(self):
        return None

    def get_data_quality(self):
        return dict(self.quality)

    def search_source_connections(self, source_ip, start_time, end_time):
        start_time = start_time.astimezone(timezone.utc)
        end_time = end_time.astimezone(timezone.utc)
        return [
            dict(event)
            for event in self.events
            if event["source_ip"] == source_ip
            and start_time <= parse_timestamp(event["timestamp"]) < end_time
        ]

    def search_connections(
        self, source_ip, destination_ip, start_time, end_time
    ):
        return [
            event
            for event in self.search_source_connections(
                source_ip, start_time, end_time
            )
            if event["destination_ip"] == destination_ip
        ]


class OfflineToolCallingLLM:
    """Selects predeclared tools without making any model/API request."""

    def __init__(self, tool_names):
        self.tool_names = tool_names
        self.invocations = 0

    def bind_tools(self, tools, **kwargs):
        available = {tool.name for tool in tools}
        if not set(self.tool_names).issubset(available):
            raise RuntimeError("Offline tool plan references an unavailable tool")
        return self

    def invoke(self, messages):
        self.invocations += 1
        if self.invocations > 1:
            return AIMessage(content="Offline validation complete.")
        return AIMessage(
            content="",
            tool_calls=[
                {"name": name, "args": {}, "id": f"offline-call-{index}"}
                for index, name in enumerate(self.tool_names)
            ],
        )


class OfflineStructuredReportLLM:
    """Provides a conservative structured draft to the real report builder."""

    def with_structured_output(self, schema, **kwargs):
        self.schema = schema
        return self

    def invoke(self, messages):
        import json

        payload = json.loads(messages[-1].content)
        events = payload.get("events", [])
        if not events:
            raise ValueError("No local evidence was supplied to the report")
        event_id = events[0].get("event_id")
        return self.schema(
            findings=[
                EvidenceFinding(
                    text=(
                        "The observed connection metadata does not establish "
                        "malicious activity or benign intent."
                    ),
                    evidence_ids=[event_id],
                )
            ],
            confidence=0.0,
            missing_evidence=[
                "Independent ground truth and related endpoint evidence"
            ],
            recommended_actions=[
                "Review the observed events with related security evidence."
            ],
        )


class SensitiveOutputSink(TextIOBase):
    """Discard agent output while retaining only tool names and success marks."""

    def __init__(self, scenario):
        self.scenario = scenario
        self.current_tool = None
        self.tool_started = None
        self.requested_tools = []
        self.successful_tools = []
        self.report_started = False

    def write(self, text):
        request_marker = "TOOL REQUEST: "
        request_start = text.find(request_marker)
        if request_start >= 0:
            self.current_tool = (
                text[request_start + len(request_marker):]
                .splitlines()[0]
                .strip()
            )
            self.tool_started = time.perf_counter()
            self.requested_tools.append(self.current_tool)
            progress(
                f"{self.scenario}: Elasticsearch-backed tool "
                f"{self.current_tool} started"
            )
        elif "TOOL RESULT:" in text or "CACHE HIT:" in text:
            if self.current_tool:
                self.successful_tools.append(self.current_tool)
                duration = (
                    time.perf_counter() - self.tool_started
                    if self.tool_started is not None else 0.0
                )
                progress(
                    f"{self.scenario}: tool {self.current_tool} "
                    f"{'cache hit' if 'CACHE HIT:' in text else 'completed'} "
                    f"in {duration:.2f}s"
                )
            self.current_tool = None
            self.tool_started = None
        return len(text)

    def flush(self):
        return None


def source_events(events, source_ip, start_time, end_time):
    return [
        event for event in events
        if event["source_ip"] == source_ip
        and start_time <= parse_timestamp(event["timestamp"]) < end_time
    ]


def pair_events(events, source_ip, destination_ip, start_time, end_time):
    return [
        event for event in source_events(
            events, source_ip, start_time, end_time
        )
        if event["destination_ip"] == destination_ip
    ]


def event_ids(events):
    return {event["event_id"] for event in events}


def rate_expectations(events, source_ip, alert_time):
    current_start = alert_time - timedelta(minutes=5)
    baseline_start = alert_time - timedelta(minutes=10)
    baseline = source_events(events, source_ip, baseline_start, current_start)
    current = source_events(events, source_ip, current_start, alert_time)
    baseline_rate = len(baseline) / 5.0
    current_rate = len(current) / 5.0
    ratio = current_rate / baseline_rate if baseline_rate > 0 else None
    return {
        "window_minutes": 5.0,
        "baseline_connections": len(baseline),
        "current_connections": len(current),
        "baseline_rate_per_minute": baseline_rate,
        "current_rate_per_minute": current_rate,
        "rate_ratio": ratio,
        "baseline_evidence_ids": event_ids(baseline),
        "current_evidence_ids": event_ids(current),
    }


def outbound_expectations(events, source_ip, alert_time, networks):
    current_start = alert_time - timedelta(minutes=5)
    baseline_start = alert_time - timedelta(minutes=10)

    def outbound(start, end):
        return [
            event for event in source_events(events, source_ip, start, end)
            if not is_internal(event["destination_ip"], networks)
        ]

    baseline = outbound(baseline_start, current_start)
    current = outbound(current_start, alert_time)

    def byte_total(observed):
        known = [
            event for event in observed
            if isinstance(event.get("orig_bytes"), int)
            and not isinstance(event.get("orig_bytes"), bool)
            and event["orig_bytes"] >= 0
        ]
        return sum(event["orig_bytes"] for event in known), len(known)

    baseline_bytes, baseline_measured = byte_total(baseline)
    current_bytes, current_measured = byte_total(current)
    baseline_missing = len(baseline) - baseline_measured
    current_missing = len(current) - current_measured
    complete = baseline_missing == 0 and current_missing == 0
    ratio = (
        current_bytes / baseline_bytes
        if complete and baseline_bytes > 0
        else None
    )
    return {
        "window_minutes": 5.0,
        "baseline_outbound_bytes": baseline_bytes,
        "current_outbound_bytes": current_bytes,
        "volume_ratio": ratio,
        "complete_byte_data": complete,
        "baseline_connection_count": len(baseline),
        "current_connection_count": len(current),
        "baseline_missing_bytes_count": baseline_missing,
        "current_missing_bytes_count": current_missing,
        "baseline_evidence_ids": event_ids(baseline),
        "current_evidence_ids": event_ids(current),
    }


def lateral_expectations(events, source_ip, alert_time, networks):
    start_time = alert_time - timedelta(minutes=5)
    source = source_events(events, source_ip, start_time, alert_time)
    lateral = [
        event for event in source
        if is_internal(event["destination_ip"], networks)
        and event["destination_ip"] != source_ip
        and event["destination_port"] in (445, 3389)
        and str(event.get("protocol", "")).lower() == "tcp"
    ]
    destinations = sorted({event["destination_ip"] for event in lateral})
    ports = {
        str(port): sum(event["destination_port"] == port for event in lateral)
        for port in (3389, 445)
    }
    states = Counter(event["connection_state"] for event in lateral)
    return {
        "window_minutes": 5.0,
        "connection_count": len(lateral),
        "unique_internal_destination_count": len(destinations),
        "unique_internal_destination_ips": destinations,
        "destination_port_counts": ports,
        "connection_state_counts": dict(sorted(states.items())),
        "evidence_ids": event_ids(lateral),
    }


def expected_tool_statistics(
    scenario, events, candidate, internal_networks
):
    source_ip = candidate["source_ip"]
    destination_ip = candidate["destination_ip"]
    alert_time = candidate["timestamp"]
    start_time, end_time = investigation_window(scenario, alert_time)
    expected = {}

    if "search_network_connections" in TOOL_PLANS[scenario]:
        expected["search_network_connections"] = event_ids(
            pair_events(
                events, source_ip, destination_ip, start_time, end_time
            )
        )
    if "search_source_connections" in TOOL_PLANS[scenario]:
        expected["search_source_connections"] = event_ids(
            source_events(events, source_ip, start_time, end_time)
        )

    if "get_port_statistics" in TOOL_PLANS[scenario]:
        matching = pair_events(
            events, source_ip, destination_ip, start_time, end_time
        )
        timestamps = sorted(parse_timestamp(event["timestamp"]) for event in matching)
        span = (
            (timestamps[-1] - timestamps[0]).total_seconds()
            if timestamps else None
        )
        expected["get_port_statistics"] = {
            "total_connections": len(matching),
            "unique_destination_ports": sorted({
                event["destination_port"] for event in matching
            }),
            "unique_port_count": len({
                event["destination_port"] for event in matching
            }),
            "evidence_ids": event_ids(matching),
            "first_seen": timestamps[0].isoformat() if timestamps else None,
            "last_seen": timestamps[-1].isoformat() if timestamps else None,
            "observed_span_seconds": span,
        }

    if "get_host_statistics" in TOOL_PLANS[scenario]:
        matching = source_events(events, source_ip, start_time, end_time)
        destinations = sorted({event["destination_ip"] for event in matching})
        expected["get_host_statistics"] = {
            "total_connections": len(matching),
            "unique_destination_ips": destinations,
            "unique_destination_count": len(destinations),
            "evidence_ids": event_ids(matching),
        }

    if "get_connection_statistics" in TOOL_PLANS[scenario]:
        matching = pair_events(
            events, source_ip, destination_ip, start_time, end_time
        )
        expected["get_connection_statistics"] = {
            "total_connections": len(matching),
            "port_counts": dict(sorted(Counter(
                event["destination_port"] for event in matching
            ).items())),
            "connection_state_counts": dict(sorted(Counter(
                event["connection_state"] for event in matching
            ).items())),
            "evidence_ids": event_ids(matching),
        }

    if "get_traffic_rate_statistics" in TOOL_PLANS[scenario]:
        expected["get_traffic_rate_statistics"] = rate_expectations(
            events, source_ip, alert_time
        )

    if "get_outbound_byte_statistics" in TOOL_PLANS[scenario]:
        expected["get_outbound_byte_statistics"] = outbound_expectations(
            events, source_ip, alert_time, internal_networks
        )

    if "get_internal_lateral_statistics" in TOOL_PLANS[scenario]:
        expected["get_internal_lateral_statistics"] = lateral_expectations(
            events, source_ip, alert_time, internal_networks
        )

    return expected


def execute_snapshot_tools(scenario, events, candidate, internal_cidr):
    repository = SnapshotRepository(events)
    tools = NetworkTools(repository)
    source_ip = candidate["source_ip"]
    destination_ip = candidate["destination_ip"]
    alert_time = candidate["timestamp"]
    start_time, end_time = investigation_window(scenario, alert_time)
    results = {}

    for name in TOOL_PLANS[scenario]:
        if name == "search_network_connections":
            results[name] = tools.search_network_connections(
                source_ip, destination_ip, start_time, end_time
            )
        elif name == "search_source_connections":
            results[name] = repository.search_source_connections(
                source_ip, start_time, end_time
            )
        elif name == "get_port_statistics":
            results[name] = tools.get_port_statistics(
                source_ip, destination_ip, start_time, end_time
            )
        elif name == "get_host_statistics":
            results[name] = tools.get_host_statistics(
                source_ip, start_time, end_time
            )
        elif name == "get_connection_statistics":
            results[name] = tools.get_connection_statistics(
                source_ip, destination_ip, start_time, end_time
            )
        elif name == "get_traffic_rate_statistics":
            results[name] = tools.get_traffic_rate_statistics(
                source_ip, alert_time
            )
        elif name == "get_outbound_byte_statistics":
            results[name] = tools.get_outbound_byte_statistics(
                source_ip, alert_time, internal_cidr
            )
        elif name == "get_internal_lateral_statistics":
            results[name] = tools.get_internal_lateral_statistics(
                source_ip, alert_time, internal_cidr
            )

    return results


STAT_KEYS = {
    "get_port_statistics": (
        "total_connections", "unique_destination_ports",
        "unique_port_count", "first_seen", "last_seen",
        "observed_span_seconds",
    ),
    "get_host_statistics": (
        "total_connections", "unique_destination_ips",
        "unique_destination_count",
    ),
    "get_connection_statistics": (
        "total_connections", "port_counts", "connection_state_counts",
    ),
    "get_traffic_rate_statistics": (
        "window_minutes", "baseline_connections", "current_connections",
        "baseline_rate_per_minute", "current_rate_per_minute", "rate_ratio",
    ),
    "get_outbound_byte_statistics": (
        "window_minutes", "baseline_outbound_bytes", "current_outbound_bytes",
        "volume_ratio", "complete_byte_data", "baseline_connection_count",
        "current_connection_count", "baseline_missing_bytes_count",
        "current_missing_bytes_count",
    ),
    "get_internal_lateral_statistics": (
        "window_minutes", "connection_count",
        "unique_internal_destination_count",
        "destination_port_counts", "connection_state_counts",
    ),
}


ID_KEYS = {
    "get_port_statistics": ("evidence_ids",),
    "get_host_statistics": ("evidence_ids",),
    "get_connection_statistics": ("evidence_ids",),
    "get_traffic_rate_statistics": (
        "baseline_evidence_ids", "current_evidence_ids",
    ),
    "get_outbound_byte_statistics": (
        "baseline_evidence_ids", "current_evidence_ids",
    ),
    "get_internal_lateral_statistics": ("evidence_ids",),
}


def values_equal(left, right):
    if isinstance(left, float) or isinstance(right, float):
        if left is None or right is None:
            return left is right
        return math.isclose(float(left), float(right), rel_tol=1e-9, abs_tol=1e-9)
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            values_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
        return len(left) == len(right) and all(
            values_equal(a, b) for a, b in zip(left, right)
        )
    return left == right


def check_snapshot_statistics(results, expected):
    checks = []
    for name, result in results.items():
        if name in ("search_network_connections", "search_source_connections"):
            checks.append(
                isinstance(result, list)
                and event_ids(result) == expected[name]
                and len(result) == len(expected[name])
            )
            continue

        for key in STAT_KEYS[name]:
            checks.append(values_equal(result.get(key), expected[name][key]))
        for key in ID_KEYS[name]:
            checks.append(
                set(result.get(key, [])) == expected[name][key]
                and len(result.get(key, [])) == len(expected[name][key])
            )
    return bool(checks) and all(checks)


def check_report_tool_statistics(details, expected):
    actual_statistics = details.get("tool_statistics", {})
    checks = []
    for name, expected_values in expected.items():
        if name not in STAT_KEYS:
            continue
        actual = actual_statistics.get(name)
        if not isinstance(actual, dict):
            return False
        for key in STAT_KEYS[name]:
            checks.append(values_equal(actual.get(key), expected_values[key]))
        for key in ID_KEYS[name]:
            actual_ids = actual.get(key, [])
            checks.append(
                set(actual_ids) == expected_values[key]
                and len(actual_ids) == len(expected_values[key])
            )
    return all(checks)


def expected_evidence(scenario, events, candidate, networks):
    start_time, end_time = investigation_window(
        scenario, candidate["timestamp"]
    )
    source_ip = candidate["source_ip"]
    destination_ip = candidate["destination_ip"]

    if scenario == "possible_exfiltration":
        current = source_events(events, source_ip, start_time, end_time)
        current = [
            event for event in current
            if not is_internal(event["destination_ip"], networks)
        ]
        baseline_start = candidate["timestamp"] - timedelta(minutes=10)
        baseline = source_events(
            events, source_ip, baseline_start, start_time
        )
        baseline = [
            event for event in baseline
            if not is_internal(event["destination_ip"], networks)
        ]
        return current, baseline

    if scenario == "lateral_movement":
        return [
            event for event in source_events(
                events, source_ip, start_time, end_time
            )
            if is_internal(event["destination_ip"], networks)
            and event["destination_ip"] != source_ip
            and event["destination_port"] in (445, 3389)
            and str(event.get("protocol", "")).lower() == "tcp"
        ], []

    if scenario in (
        "host_scan",
        "unusual_traffic",
        "normal_traffic",
    ):
        current = source_events(events, source_ip, start_time, end_time)
        if scenario == "unusual_traffic":
            baseline_start = candidate["timestamp"] - timedelta(minutes=10)
            baseline = source_events(
                events, source_ip, baseline_start, start_time
            )
            return current, baseline
        return current, []

    return pair_events(
        events, source_ip, destination_ip, start_time, end_time
    ), []


def count_scenario_evidence(scenario, events, candidate, networks):
    current, _ = expected_evidence(scenario, events, candidate, networks)
    return len(current)


def make_alert(scenario, candidate):
    return AlertSchema(
        alert_id=f"LOCAL-VALIDATION-{scenario}",
        rule_id="LOCAL-VALIDATION",
        rule_type="network",
        alert_type=scenario,
        severity="low",
        timestamp=candidate["timestamp"],
        source=Source(ip=candidate["source_ip"]),
        target=Target(ip=candidate["destination_ip"]),
    )


def validate_result(result, expected_ids, valid_event_ids, valid_doc_keys):
    if not isinstance(result, InvestigationResultSchema):
        return False, False, False, 0
    try:
        validated = InvestigationResultSchema.model_validate(result.model_dump())
    except Exception:
        return False, False, False, 0

    evidence_ids = [
        entry.get("event_id")
        for entry in validated.evidence
        if isinstance(entry, dict)
    ]
    reference_ids = []
    for finding in validated.details.get("finding_evidence_refs", []):
        if isinstance(finding, dict):
            reference_ids.extend(finding.get("evidence_ids", []))

    evidence_consistent = (
        set(evidence_ids) == expected_ids
        and len(evidence_ids) == len(set(evidence_ids))
        and all(identifier in valid_event_ids for identifier in evidence_ids)
        and all(identifier in valid_event_ids for identifier in reference_ids)
        and all(
            identifier in {document_id for _, document_id in valid_doc_keys}
            for identifier in evidence_ids
        )
    )
    report_valid = (
        validated.status == "completed"
        and bool(validated.findings)
        and bool(validated.recommended_actions)
        and 0.0 <= validated.confidence <= 1.0
    )
    unsupported_count = unsupported_conclusion_count(validated.findings)
    return True, report_valid, evidence_consistent, unsupported_count


def unsupported_conclusion_count(findings):
    """Flag unsupported certainty claims without exposing report text."""
    patterns = (
        r"\bconfirmed\s+(?:attack|compromise|exfiltration|"
        r"lateral movement|malicious activity)\b",
        r"\b(?:is|was|are|were)\s+(?:definitely\s+)?"
        r"(?:malicious|compromised|exfiltrated|benign|safe|harmless)\b",
        r"\b(?:proves?|demonstrates?)\b.{0,60}\b"
        r"(?:attack|compromise|exfiltration|lateral movement)\b",
    )
    count = 0
    for finding in findings:
        text = finding.lower()
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                sentence_start = max(
                    text.rfind(".", 0, match.start()),
                    text.rfind(";", 0, match.start()),
                    text.rfind("!", 0, match.start()),
                    text.rfind("?", 0, match.start()),
                ) + 1
                prefix = text[sentence_start:match.start()]
                if not re.search(
                    r"\b(?:not|no|without|insufficient|cannot|does not|do not)\b",
                    prefix,
                ):
                    count += 1
                    break
            else:
                continue
            break
    return count


def classify_llm_error(exc):
    chain = []
    current = exc
    while current is not None and current not in chain:
        chain.append(current)
        current = current.__cause__ or current.__context__
    text = " ".join(
        f"{type(error).__name__} {error}".lower()
        for error in chain
    )
    token_limit = any(marker in text for marker in (
        "token limit",
        "too many tokens",
        "maximum context",
        "context length",
        "max_tokens",
    ))
    rate_limit = any(marker in text for marker in (
        "rate limit",
        "too many requests",
        "http 429",
        "status code 429",
    ))
    timeout = any(marker in text for marker in (
        "timed out",
        "timeout",
        "deadline exceeded",
    ))
    authentication = any(marker in text for marker in (
        "authentication",
        "api key",
        "unauthorized",
        "http 401",
        "status code 401",
        "http 403",
        "status code 403",
        "forbidden",
    ))
    llm_failure = any(
        "llm" in type(error).__name__.lower()
        or timeout
        or rate_limit
        or authentication
        for error in chain
    )
    category = (
        "token-limit error" if token_limit
        else "rate-limit error" if rate_limit
        else "timeout error" if timeout
        else "authentication/authorization error" if authentication
        else "LLM error" if llm_failure
        else type(exc).__name__
    )
    return category, token_limit, llm_failure


def report_error_code(exc):
    """Classify report failures without printing exception text or evidence."""
    message = str(exc).lower()
    known_errors = (
        ("cannot build a completed report without evidence", "empty_report_evidence"),
        ("llm returned no investigation findings", "empty_llm_findings"),
        ("investigation finding cannot be empty", "empty_finding_text"),
        ("every finding must cite evidence ids", "missing_finding_evidence"),
        ("unknown evidence ids:", "unknown_finding_evidence"),
        ("baseline finding does not cite baseline evidence", "baseline_citation_mismatch"),
        ("current-period finding does not cite current evidence", "current_citation_mismatch"),
        ("llm finding contains an incorrect duration", "duration_claim_mismatch"),
        ("llm finding contains unsupported numerical claims", "unsupported_numerical_claim"),
        ("llm returned no valid investigation findings", "no_valid_llm_findings"),
    )
    if "llm finding contains unsupported numerical claims" in message:
        detail_match = re.search(
            r"\(rule=([a-z0-9_]+),\s*value=([^)]+)\)",
            str(exc),
        )
        if detail_match:
            rule_name = detail_match.group(1)
            raw_value = detail_match.group(2).strip()
            safe_value = re.sub(r"\s+", "_", raw_value)[:40]
            return f"unsupported_numerical_claim(rule={rule_name},value={safe_value})"
        return "unsupported_numerical_claim"
    for marker, code in known_errors:
        if marker in message:
            return code
    if "json_schema" in message or "response_format" in message:
        return "structured_output_compatibility_or_schema_error"
    if type(exc).__name__ == "ValidationError":
        return "pydantic_validation_error"
    if isinstance(exc, ValueError):
        return "unclassified_value_error"
    return type(exc).__name__


def mismatch_value_summary(key, expected, actual):
    if key == "evidence_ids" or key.endswith("_evidence_ids"):
        expected_values = expected if isinstance(expected, (list, tuple, set)) else []
        actual_values = actual if isinstance(actual, (list, tuple, set)) else []
        expected_ids = {
            value for value in expected_values if isinstance(value, str)
        }
        actual_ids = {
            value for value in actual_values if isinstance(value, str)
        }
        return (
            f"expected={len(expected_ids)},actual={len(actual_ids)},"
            f"missing={len(expected_ids - actual_ids)},"
            f"unexpected={len(actual_ids - expected_ids)}"
        )
    if isinstance(expected, dict) or isinstance(actual, dict):
        expected_count = len(expected) if isinstance(expected, dict) else 0
        actual_count = len(actual) if isinstance(actual, dict) else 0
        return f"expected_fields={expected_count},actual_fields={actual_count}"
    if isinstance(expected, (list, tuple, set)) or isinstance(actual, (list, tuple, set)):
        expected_count = len(expected) if isinstance(expected, (list, tuple, set)) else 0
        actual_count = len(actual) if isinstance(actual, (list, tuple, set)) else 0
        return f"expected_items={expected_count},actual_items={actual_count}"
    if (
        isinstance(expected, (int, float))
        and not isinstance(expected, bool)
        and isinstance(actual, (int, float))
        and not isinstance(actual, bool)
    ):
        return f"expected={expected},actual={actual}"
    return (
        f"expected_present={expected is not None},"
        f"actual_present={actual is not None}"
    )


def report_tool_statistics_mismatches(details, expected):
    actual_statistics = details.get("tool_statistics", {})
    mismatches = []
    for name, expected_values in expected.items():
        if name not in STAT_KEYS:
            continue
        actual = actual_statistics.get(name)
        if not isinstance(actual, dict):
            mismatches.append(f"{name}.missing")
            continue
        for key in STAT_KEYS[name]:
            actual_value = actual.get(key)
            expected_value = expected_values[key]
            if not values_equal(actual_value, expected_value):
                mismatches.append(
                    f"{name}.{key}("
                    f"{mismatch_value_summary(key, expected_value, actual_value)})"
                )
        for key in ID_KEYS[name]:
            actual_ids = actual.get(key, [])
            expected_ids = expected_values[key]
            if (
                not isinstance(actual_ids, (list, tuple, set))
                or not all(isinstance(item, str) for item in actual_ids)
                or set(actual_ids) != expected_ids
                or len(actual_ids) != len(expected_ids)
            ):
                mismatches.append(
                    f"{name}.{key}("
                    f"{mismatch_value_summary(key, expected_ids, actual_ids)})"
                )
    return mismatches


def report_summary_mismatches(details, events):
    timestamps = sorted(parse_timestamp(event["timestamp"]) for event in events)
    ports = sorted({event["destination_port"] for event in events})
    destinations = sorted({event["destination_ip"] for event in events})
    expected = {
        "total_connections": len(events),
        "unique_destination_ports": ports,
        "unique_port_count": len(ports),
        "unique_destination_ips": destinations,
        "unique_destination_count": len(destinations),
        "evidence_ids": event_ids(events),
        "first_seen": timestamps[0].isoformat() if timestamps else None,
        "last_seen": timestamps[-1].isoformat() if timestamps else None,
        "observed_span_seconds": (
            (timestamps[-1] - timestamps[0]).total_seconds()
            if timestamps else None
        ),
    }
    mismatches = []
    for key, expected_value in expected.items():
        actual_value = details.get(key)
        if key == "evidence_ids":
            matches = (
                isinstance(actual_value, list)
                and all(isinstance(item, str) for item in actual_value)
                and set(actual_value) == set(expected_value)
                and len(actual_value) == len(expected_value)
            )
        else:
            matches = values_equal(actual_value, expected_value)
        if not matches:
            mismatches.append(
                f"report.{key}("
                f"{mismatch_value_summary(key, expected_value, actual_value)})"
            )
    return mismatches


def result_evidence_mismatches(
    result, expected_ids, valid_event_ids, valid_doc_keys
):
    if not isinstance(result, InvestigationResultSchema):
        return ["result.type_invalid"]
    try:
        validated = InvestigationResultSchema.model_validate(
            result.model_dump()
        )
    except Exception as exc:
        return [f"result.schema_invalid({type(exc).__name__})"]

    evidence_ids = [
        entry.get("event_id")
        for entry in validated.evidence
        if isinstance(entry, dict)
    ]
    evidence_set = {
        identifier for identifier in evidence_ids
        if isinstance(identifier, str)
    }
    diagnostics = []
    if (
        evidence_set != expected_ids
        or len(evidence_ids) != len(evidence_set)
    ):
        diagnostics.append(
            "result.evidence("
            f"expected={len(expected_ids)},actual={len(evidence_ids)},"
            f"missing={len(expected_ids - evidence_set)},"
            f"unexpected={len(evidence_set - expected_ids)},"
            f"duplicates={len(evidence_ids) - len(evidence_set)})"
        )
    valid_ids = set(valid_event_ids)
    unknown_evidence = sum(
        not isinstance(identifier, str) or identifier not in valid_ids
        for identifier in evidence_ids
    )
    if unknown_evidence:
        diagnostics.append(f"result.unknown_evidence_count={unknown_evidence}")
    document_ids = {document_id for _, document_id in valid_doc_keys}
    unknown_documents = sum(
        not isinstance(identifier, str) or identifier not in document_ids
        for identifier in evidence_ids
    )
    if unknown_documents:
        diagnostics.append(f"result.unknown_document_id_count={unknown_documents}")

    references = []
    for finding in validated.details.get("finding_evidence_refs", []):
        if isinstance(finding, dict):
            references.extend(finding.get("evidence_ids", []))
    invalid_references = sum(
        not isinstance(identifier, str) or identifier not in valid_ids
        for identifier in references
    )
    if invalid_references:
        diagnostics.append(
            f"result.invalid_finding_reference_count={invalid_references}"
        )
    return diagnostics


def report_summary_matches(details, events):
    return not report_summary_mismatches(details, events)


def metrics_summary(expected):
    summary = {}
    for name, values in expected.items():
        if name == "get_port_statistics":
            summary["pair_connections"] = values["total_connections"]
            summary["unique_ports"] = values["unique_port_count"]
        elif name == "get_host_statistics":
            summary["source_connections"] = values["total_connections"]
            summary["unique_destinations"] = values["unique_destination_count"]
        elif name == "get_connection_statistics":
            summary["pair_connections"] = values["total_connections"]
            summary["unique_ports"] = len(values["port_counts"])
            summary["connection_states"] = values["connection_state_counts"]
        elif name == "get_traffic_rate_statistics":
            summary["baseline_connections"] = values["baseline_connections"]
            summary["current_connections"] = values["current_connections"]
            summary["rate_ratio"] = values["rate_ratio"]
        elif name == "get_outbound_byte_statistics":
            summary["baseline_outbound_bytes"] = values["baseline_outbound_bytes"]
            summary["current_outbound_bytes"] = values["current_outbound_bytes"]
            summary["byte_data_complete"] = values["complete_byte_data"]
            summary["missing_byte_fields"] = (
                values["baseline_missing_bytes_count"]
                + values["current_missing_bytes_count"]
            )
        elif name == "get_internal_lateral_statistics":
            summary["lateral_connections"] = values["connection_count"]
            summary["internal_destinations"] = (
                values["unique_internal_destination_count"]
            )
            summary["lateral_states"] = values["connection_state_counts"]
    return summary


def run_scenario(
    scenario,
    candidate,
    events,
    discovery_start,
    internal_cidr,
    internal_networks,
    document_keys,
    client,
    llm_mode,
):
    started = time.perf_counter()
    result_row = {
        "scenario": scenario,
        "real_evidence": 0,
        "tools": ",".join(TOOL_PLANS[scenario]),
        "statistics": "NOT VERIFIED",
        "repository": "NOT VERIFIED",
        "report": "NOT VERIFIED",
        "consistency": "NOT VERIFIED",
        "attack_detection": "NOT VERIFIED",
        "pipeline": "NOT VERIFIED",
        "verdict": "NOT ADJUDICATED",
        "confidence": "n/a",
        "llm": "NOT VERIFIED",
        "token_limit_issue": (
            "NOT APPLICABLE" if llm_mode == "mock" else "NOT VERIFIED"
        ),
        "unsupported_conclusions": "NOT VERIFIED",
        "duration": 0.0,
        "error": "none",
        "diagnostics": [],
    }

    if candidate is None:
        result_row["error"] = "no suitable configured source was available"
        result_row["duration"] = time.perf_counter() - started
        return result_row

    progress(f"{scenario}: local evidence and expected-result calculation started")
    evidence, baseline = expected_evidence(
        scenario, events, candidate, internal_networks
    )
    result_row["real_evidence"] = len(evidence)
    expected_ids = event_ids(evidence)
    expected_baseline_ids = event_ids(baseline)
    result_row["metrics"] = {}

    try:
        progress(f"{scenario}: local statistics cross-check started")
        expected_stats = expected_tool_statistics(
            scenario, events, candidate, internal_networks
        )
        snapshot_results = execute_snapshot_tools(
            scenario, events, candidate, internal_cidr
        )
        snapshot_stats_valid = check_snapshot_statistics(
            snapshot_results, expected_stats
        )
        result_row["metrics"] = metrics_summary(expected_stats)
        result_row["statistics"] = (
            "PASS (local tools vs independent calculation)"
            if snapshot_stats_valid else "FAIL"
        )
        progress(
            f"{scenario}: local statistics cross-check "
            f"{'passed' if snapshot_stats_valid else 'failed'}"
        )
    except Exception as exc:
        expected_stats = {}
        snapshot_stats_valid = False
        result_row["statistics"] = "FAIL"
        result_row["error"] = type(exc).__name__
        progress(
            f"{scenario}: local statistics cross-check failed "
            f"({safe_error_category(exc)})"
        )

    alert = make_alert(scenario, candidate)
    repository = ElasticNetworkRepository(client=client)
    sink = SensitiveOutputSink(scenario)
    sink.repository_queries_succeeded = 0
    sink.repository_queries_failed = 0
    sink._in_network_tool = False

    orig_search_connections = repository.search_connections
    orig_search_source_connections = repository.search_source_connections

    def tracked_search_connections(*args, **kwargs):
        try:
            res = orig_search_connections(*args, **kwargs)
            sink.repository_queries_succeeded += 1
            return res
        except Exception:
            sink.repository_queries_failed += 1
            raise

    def tracked_search_source_connections(*args, **kwargs):
        direct_tool = not sink._in_network_tool
        started_tool = time.perf_counter()
        if direct_tool:
            sink.requested_tools.append("search_source_connections")
            progress(
                f"{scenario}: Elasticsearch-backed tool "
                "search_source_connections started"
            )
        try:
            res = orig_search_source_connections(*args, **kwargs)
            sink.repository_queries_succeeded += 1
            if direct_tool:
                sink.successful_tools.append("search_source_connections")
                progress(
                    f"{scenario}: tool search_source_connections completed "
                    f"in {time.perf_counter() - started_tool:.2f}s"
                )
            return res
        except Exception:
            sink.repository_queries_failed += 1
            raise

    repository.search_connections = tracked_search_connections
    repository.search_source_connections = tracked_search_source_connections

    class TrackedNetworkTools(NetworkTools):
        def _run_tracked(self, name, fn, *args, **kwargs):
            sink.requested_tools.append(name)
            started_tool = time.perf_counter()
            progress(
                f"{scenario}: Elasticsearch-backed tool {name} started"
            )
            sink._in_network_tool = True
            try:
                res = fn(*args, **kwargs)
            finally:
                sink._in_network_tool = False
            sink.successful_tools.append(name)
            progress(
                f"{scenario}: tool {name} completed "
                f"in {time.perf_counter() - started_tool:.2f}s"
            )
            return res

        def search_network_connections(self, *args, **kwargs):
            return self._run_tracked(
                "search_network_connections",
                super().search_network_connections,
                *args,
                **kwargs,
            )

        def get_port_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_port_statistics",
                super().get_port_statistics,
                *args,
                **kwargs,
            )

        def get_host_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_host_statistics",
                super().get_host_statistics,
                *args,
                **kwargs,
            )

        def get_connection_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_connection_statistics",
                super().get_connection_statistics,
                *args,
                **kwargs,
            )

        def get_traffic_rate_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_traffic_rate_statistics",
                super().get_traffic_rate_statistics,
                *args,
                **kwargs,
            )

        def get_outbound_byte_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_outbound_byte_statistics",
                super().get_outbound_byte_statistics,
                *args,
                **kwargs,
            )

        def get_internal_lateral_statistics(self, *args, **kwargs):
            return self._run_tracked(
                "get_internal_lateral_statistics",
                super().get_internal_lateral_statistics,
                *args,
                **kwargs,
            )
    def report_builder_with_progress(*args, **kwargs):
        sink.report_started = True
        report_started = time.perf_counter()
        progress(f"{scenario}: report generation started")
        try:
            result = real_build_network_report(*args, **kwargs)
        except Exception as exc:
            diagnostic_code = report_error_code(exc)
            progress(
                f"{scenario}: report generation failed after "
                f"{time.perf_counter() - report_started:.2f}s "
                f"({safe_error_category(exc)}; {diagnostic_code})"
            )
            raise
        progress(
            f"{scenario}: report generation completed in "
            f"{time.perf_counter() - report_started:.2f}s"
        )
        return result

    report_llm = (
        OfflineStructuredReportLLM()
        if llm_mode == "mock" else None
    )

    def report_llm_factory():
        model = report_llm if llm_mode == "mock" else build_network_llm()
        return ProgressLLM(model, scenario, "report LLM")

    try:
        progress(f"{scenario}: agent investigation started")
        if llm_mode == "mock":
            tool_llm = OfflineToolCallingLLM(TOOL_PLANS[scenario])
            with patch(
                "app.modules.agents.network.report.build_network_llm",
                side_effect=report_llm_factory,
            ), patch(
                "app.modules.agents.network.agent.build_network_report",
                side_effect=report_builder_with_progress,
            ), patch(
                "app.modules.agents.network.agent.NetworkTools",
                TrackedNetworkTools,
            ):
                with redirect_stdout(sink), redirect_stderr(sink):
                    result = investigate_network(
                        alert=alert,
                        repository=repository,
                        llm=ProgressLLM(
                            tool_llm, scenario, "agent LLM"
                        ),
                    )
        else:
            tool_llm = ProgressLLM(
                build_network_llm(), scenario, "agent LLM"
            )
            previous_logging_disable = logging.root.manager.disable
            logging.disable(logging.CRITICAL)
            try:
                with patch(
                    "app.modules.agents.network.report.build_network_llm",
                    side_effect=report_llm_factory,
                ), patch(
                    "app.modules.agents.network.agent.build_network_report",
                    side_effect=report_builder_with_progress,
                ), patch(
                    "app.modules.agents.network.agent.NetworkTools",
                    TrackedNetworkTools,
                ), redirect_stdout(sink), redirect_stderr(sink):
                    result = investigate_network(
                        alert=alert,
                        repository=repository,
                        llm=tool_llm,
                    )
            finally:
                logging.disable(previous_logging_disable)
        progress(f"{scenario}: agent investigation completed")
    except Exception as exc:
        result_row["duration"] = time.perf_counter() - started
        result_row["tools"] = ",".join(sink.successful_tools)
        tools_succeeded = set(TOOL_PLANS[scenario]).issubset(
            set(sink.successful_tools)
        )
        if (
            result_row["real_evidence"] == 0
            and tools_succeeded
            and type(exc).__name__ == "NetworkEvidenceError"
        ):
            result_row["repository"] = "PASS (complete query; no scenario matches)"
            result_row["pipeline"] = "NOT VERIFIED"
            result_row["report"] = "NOT VERIFIED"
            result_row["consistency"] = "NOT VERIFIED"
            result_row["error"] = "no matching scenario evidence"
            result_row["llm"] = (
                "PASS (agent; report not reached)"
                if llm_mode == "live"
                else "PASS (offline mock; report not reached)"
            )
            result_row["token_limit_issue"] = (
                "NO" if llm_mode == "live" else "NOT APPLICABLE"
            )
        else:
            error_category, token_limit, llm_failure = classify_llm_error(exc)
            report_attempted = sink.report_started
            if report_attempted and not llm_failure:
                error_category = "report generation/validation error"
            result_row["error"] = error_category
            if report_attempted:
                result_row["diagnostics"].append(
                    f"report_error={report_error_code(exc)}"
                )
            repo_succeeded = (
                sink.repository_queries_succeeded > 0
                and sink.repository_queries_failed == 0
            )
            result_row["repository"] = (
                "PASS" if (tools_succeeded or repo_succeeded) else "FAIL"
            )
            result_row["pipeline"] = "FAIL"
            if report_attempted:
                result_row["report"] = "FAIL"
            result_row["llm"] = (
                "FAIL" if llm_failure
                else "FAIL (report generation/validation)"
                if report_attempted
                else "PASS (agent call; later stage failed)"
                if llm_mode == "live" and sink.requested_tools
                else "NOT VERIFIED"
            )
            result_row["token_limit_issue"] = (
                "YES" if token_limit
                else "NO" if llm_failure
                else "NOT VERIFIED"
            )
        if result_row["error"] == "no matching scenario evidence":
            progress(
                f"{scenario}: investigation completed; no scenario evidence "
                "matched, so the report was not reached"
            )
        else:
            progress(
                f"{scenario}: agent investigation failed "
                f"({result_row['error']})"
            )
        return result_row

    result_row["duration"] = time.perf_counter() - started
    result_row["tools"] = ",".join(sink.successful_tools)
    result_row["llm"] = (
        "PASS (live agent and report)"
        if llm_mode == "live"
        else "PASS (offline mock)"
    )
    result_row["token_limit_issue"] = (
        "NO" if llm_mode == "live" else "NOT APPLICABLE"
    )
    tools_succeeded = set(TOOL_PLANS[scenario]).issubset(
        set(sink.successful_tools)
    )
    progress(f"{scenario}: validating returned report and evidence")
    details = result.details
    tool_stat_mismatches = report_tool_statistics_mismatches(
        details, expected_stats
    )
    actual_tool_stats_valid = not tool_stat_mismatches
    summary_mismatches = report_summary_mismatches(details, evidence)
    if tool_stat_mismatches:
        result_row["diagnostics"].extend(
            f"tool_stat_mismatch={item}"
            for item in tool_stat_mismatches
        )
    if summary_mismatches:
        result_row["diagnostics"].extend(
            f"report_summary_mismatch={item}"
            for item in summary_mismatches
        )
    report_evidence_ids = details.get("evidence_ids", [])
    report_ids = (
        set(report_evidence_ids)
        if isinstance(report_evidence_ids, list)
        and all(isinstance(item, str) for item in report_evidence_ids)
        else set()
    )
    report_stats_match = (
        report_ids == expected_ids
        and isinstance(report_evidence_ids, list)
        and len(report_evidence_ids) == len(expected_ids)
        and not summary_mismatches
    )

    expected_result_ids = expected_ids | expected_baseline_ids
    valid_event_ids = {event["event_id"] for event in events}
    evidence_mismatches = result_evidence_mismatches(
        result,
        expected_result_ids,
        valid_event_ids,
        document_keys,
    )
    if evidence_mismatches:
        result_row["diagnostics"].extend(
            f"evidence_mismatch={item}" for item in evidence_mismatches
        )

    try:
        (
            validated_result,
            report_valid,
            evidence_consistent,
            unsupported_count,
        ) = validate_result(
            result,
            expected_result_ids,
            valid_event_ids,
            document_keys,
        )
    except Exception:
        validated_result, report_valid, evidence_consistent = False, False, False
        unsupported_count = 0

    stats_valid = (
        snapshot_stats_valid
        and actual_tool_stats_valid
        and report_stats_match
    )
    result_row["statistics"] = "PASS" if stats_valid else "FAIL"
    quality = details.get("data_quality")
    result_row["repository"] = (
        "PASS"
        if isinstance(quality, dict)
        and all(key in quality for key in (
            "malformed_records",
            "duplicates_removed",
            "duplicate_id_conflicts",
            "issues",
        ))
        else "FAIL"
    )
    result_row["report"] = "PASS" if validated_result and report_valid else "FAIL"
    result_row["consistency"] = (
        "PASS" if evidence_consistent else "FAIL"
    )
    result_row["unsupported_conclusions"] = (
        f"{unsupported_count} flagged"
        if unsupported_count
        else "none flagged"
    )
    result_row["pipeline"] = (
        "PASS"
        if tools_succeeded
        and stats_valid
        and result_row["repository"] == "PASS"
        and report_valid
        and validated_result
        and evidence_consistent
        and unsupported_count == 0
        else "FAIL"
    )
    progress(
        f"{scenario}: result validation "
        f"{'passed' if result_row['pipeline'] == 'PASS' else 'failed'}"
    )
    result_row["verdict"] = "NOT ADJUDICATED"
    result_row["confidence"] = (
        f"{result.confidence:.2f} ({llm_mode})"
    )
    if not tools_succeeded:
        result_row["error"] = "one or more planned tools did not complete"
    return result_row


def print_results(rows, discovery_count, valid_count, quality, window, llm_mode):
    invalid_count = sum(
        count
        for name, count in quality.items()
        if name not in ("duplicates_removed", "duplicate_id_conflicts")
    )
    print(f"NETWORK SCENARIO VALIDATION (LLM MODE: {llm_mode})")
    print(
        f"Discovery window: {window.total_seconds() / 60:.0f} minutes; "
        f"documents={discovery_count}; validated={valid_count}; "
        f"invalid={invalid_count}; duplicates_removed="
        f"{quality.get('duplicates_removed', 0)}; duplicate_conflicts="
        f"{quality.get('duplicate_id_conflicts', 0)}"
    )
    if llm_mode == "mock":
        print("External LLM requests: 0; external tokens: 0")
    else:
        print(
            "Live LLM enabled with explicit lab-data and external-processing "
            "attestations; token usage is not exposed by the agent interface."
        )
    print(
        "scenario | evidence | tools | stats | repository | report | "
        "evidence consistency | LLM | token-limit | unsupported | "
        "pipeline | detection | seconds | error"
    )
    for row in rows:
        print(
            f"{row['scenario']} | {row['real_evidence']} | "
            f"{row['tools']} | {row['statistics']} | "
            f"{row['repository']} | {row['report']} | "
            f"{row['consistency']} | {row['llm']} | "
            f"{row['token_limit_issue']} | "
            f"{row['unsupported_conclusions']} | {row['pipeline']} | "
            f"{row['attack_detection']} | {row['duration']:.2f} | "
            f"{row['error']}"
        )
        print(f"  Key statistics: {row.get('metrics', {})}")
        if row.get("diagnostics"):
            print(
                "  Sanitized diagnostics: "
                f"{'; '.join(row['diagnostics'])}"
            )
        print(
            f"  Verdict: {row['verdict']}; "
            f"confidence: {row['confidence']}; "
            "attack detection: NOT VERIFIED (no independent ground truth)"
        )

    counts = Counter(row["pipeline"] for row in rows)
    print(
        "Pipeline totals: "
        f"PASS={counts['PASS']}, FAIL={counts['FAIL']}, "
        f"NOT VERIFIED={counts['NOT VERIFIED']}"
    )
    print(
        "Detection totals: PASS=0, FAIL=0, "
        f"NOT VERIFIED={len(rows)}"
    )
    if llm_mode == "live":
        print(
            "Token-limit errors are classified from exception chains; "
            "successful-call token totals are unavailable."
        )


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Validate Network Agent scenarios with real Zeek data. "
            "Live mode can transmit alert and evidence telemetry externally."
        )
    )
    parser.add_argument(
        "--llm",
        choices=("mock", "live"),
        default="mock",
        help="LLM mode; defaults to the offline mock",
    )
    parser.add_argument(
        "--approved-lab-data",
        action="store_true",
        help=(
            "Attest that the configured Elasticsearch records selected "
            "for this run are educational-lab data approved for external "
            "LLM processing (required for live mode)"
        ),
    )
    parser.add_argument(
        "--confirm-external-llm",
        action="store_true",
        help=(
            "Explicitly authorize sending selected alert/evidence telemetry "
            "to the configured LLM provider (required for live mode)"
        ),
    )
    parser.add_argument(
        "--scenario",
        nargs="+",
        choices=SCENARIOS,
        dest="scenarios",
        help="Run only the specified scenario(s); defaults to all scenarios",
    )
    args = parser.parse_args(argv)
    if args.scenarios:
        args.scenarios = tuple(dict.fromkeys(args.scenarios))
    else:
        args.scenarios = SCENARIOS
    if args.llm == "live" and not (
        args.approved_lab_data and args.confirm_external_llm
    ):
        parser.error(
            "live mode requires both --approved-lab-data and "
            "--confirm-external-llm"
        )
    if args.llm == "mock" and (
        args.approved_lab_data or args.confirm_external_llm
    ):
        parser.error("live-mode confirmation flags cannot be used with mock mode")
    return args


def main(argv=None):
    args = parse_arguments(argv)
    try:
        configured_cidr, internal_networks = load_internal_networks()
    except Exception as exc:
        print(f"INTERNAL_NETWORK_CONFIGURATION=FAIL ({type(exc).__name__})")
        return 1

    rows = []
    with ElasticsearchClient() as client:
        try:
            progress(
                "Elasticsearch: document retrieval started "
                "(bounded search; no automatic client retries)"
            )
            hits, discovery_start, discovery_end, window = (
                discover_real_documents(client)
            )
            progress("Elasticsearch: validating retrieved documents")
            validation_started = time.perf_counter()
            events, quality, document_keys = validate_discovered_hits(hits)
            progress(
                "Elasticsearch: document validation completed in "
                f"{time.perf_counter() - validation_started:.2f}s "
                f"({len(events)} valid records)"
            )
        except Exception as exc:
            error_category = safe_error_category(exc)
            progress(f"REAL_DATA_DISCOVERY=FAIL ({error_category})")
            for scenario in args.scenarios:
                rows.append({
                    "scenario": scenario,
                    "real_evidence": 0,
                    "tools": "not run",
                    "statistics": "NOT VERIFIED",
                    "repository": "NOT VERIFIED",
                    "report": "NOT VERIFIED",
                    "consistency": "NOT VERIFIED",
                    "attack_detection": "NOT VERIFIED",
                    "pipeline": "NOT VERIFIED",
                    "verdict": "NOT ADJUDICATED",
                    "confidence": "n/a",
                    "llm": "NOT VERIFIED",
                    "token_limit_issue": "NOT VERIFIED",
                    "unsupported_conclusions": "NOT VERIFIED",
                    "duration": 0.0,
                    "error": error_category,
                })
            print_results(
                rows, 0, 0, Counter(), timedelta(0), args.llm
            )
            return 1

        if not events:
            print("REAL_DATA_DISCOVERY=FAIL (no valid connection records)")
            for scenario in args.scenarios:
                rows.append({
                    "scenario": scenario,
                    "real_evidence": 0,
                    "tools": "not run",
                    "statistics": "NOT VERIFIED",
                    "repository": "NOT VERIFIED",
                    "report": "NOT VERIFIED",
                    "consistency": "NOT VERIFIED",
                    "attack_detection": "NOT VERIFIED",
                    "pipeline": "NOT VERIFIED",
                    "verdict": "NOT ADJUDICATED",
                    "confidence": "n/a",
                    "llm": "NOT VERIFIED",
                    "token_limit_issue": "NOT VERIFIED",
                    "unsupported_conclusions": "NOT VERIFIED",
                    "duration": 0.0,
                    "error": "no valid Zeek events in bounded window",
                })
            print_results(
                rows, len(hits), 0, quality, window, args.llm
            )
            return 1

        candidates = discover_scenario_inputs(
            events, discovery_start, internal_networks
        )
        progress(
            f"Scenario execution: running {len(args.scenarios)} "
            "scenario(s) sequentially"
        )
        for scenario in args.scenarios:
            scenario_started = time.perf_counter()
            progress(f"{scenario}: scenario started")
            try:
                row = run_scenario(
                    scenario=scenario,
                    candidate=candidates.get(scenario),
                    events=events,
                    discovery_start=discovery_start,
                    internal_cidr=configured_cidr,
                    internal_networks=internal_networks,
                    document_keys=document_keys,
                    client=client,
                    llm_mode=args.llm,
                )
            except Exception as exc:
                row = {
                    "scenario": scenario,
                    "real_evidence": 0,
                    "tools": "not completed",
                    "statistics": "FAIL",
                    "repository": "FAIL",
                    "report": "NOT VERIFIED",
                    "consistency": "NOT VERIFIED",
                    "attack_detection": "NOT VERIFIED",
                    "pipeline": "FAIL",
                    "verdict": "NOT ADJUDICATED",
                    "confidence": "n/a",
                    "llm": "FAIL" if args.llm == "live" else "NOT VERIFIED",
                    "token_limit_issue": "NOT VERIFIED",
                    "unsupported_conclusions": "NOT VERIFIED",
                    "duration": 0.0,
                    "error": safe_error_category(exc),
                }
            row["duration"] = time.perf_counter() - scenario_started
            rows.append(row)
            status = row.get("pipeline", "NOT VERIFIED")
            if status not in ("PASS", "FAIL", "NOT VERIFIED"):
                status = "NOT VERIFIED"
            progress(
                f"{scenario}: {status} in {row['duration']:.2f}s; "
                f"error={row['error']}"
            )

    print_results(rows, len(hits), len(events), quality, window, args.llm)
    failed = any(
        row.get(status) == "FAIL"
        for row in rows
        for status in (
            "statistics",
            "repository",
            "report",
            "consistency",
            "pipeline",
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
