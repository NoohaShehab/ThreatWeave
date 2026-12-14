import json
import math
import os
import re
from uuid import uuid4

from pydantic import BaseModel, Field
from langchain_core.messages import (
    HumanMessage,
    SystemMessage,
)

from app.modules.agents.network.llm import build_network_llm
from app.schemas.investigations import InvestigationResultSchema

from app.modules.agents.network.exceptions import NetworkLLMError

class EvidenceFinding(BaseModel):
    text: str
    evidence_ids: list[str] = Field(
        default_factory=list
    )

class NetworkDraft(BaseModel):
    findings: list[EvidenceFinding] = Field(
        default_factory=list
    )
    confidence: float = Field(ge=0, le=1)
    missing_evidence: list[str] = Field(
        default_factory=list
    )
    recommended_actions: list[str] = Field(
        default_factory=list
    )


SAFE_RECOMMENDATIONS = [
    "Review whether the observed activity is authorized.",
    "Correlate the network findings with other security logs.",
    "Review related events before proposing a response action.",
]


def _is_structured_output_validation_error(exc: Exception) -> bool:
    message = str(exc).lower()
    indicators = (
        "json_validate_failed",
        "invalid_json",
        "failed to parse",
        "structured output",
        "validation error",
    )
    return any(indicator in message for indicator in indicators)


def validate_recommended_actions(
    recommendations: object,
    *,
    max_count: int = 5,
) -> list[str]:
    """Keep recommendations investigative and non-executing."""
    if not isinstance(recommendations, list):
        return list(SAFE_RECOMMENDATIONS)

    unsafe_patterns = (
        r"\b(?:automatically|immediately)\s+(?:block|isolate|disable|"
        r"disconnect|quarantine|terminate|shutdown|reset|delete|wipe)\b",
        r"\b(?:delete|wipe|erase|terminate|shutdown|reboot|kill)\b",
        r"\b(?:block|isolate|disable|disconnect|quarantine|"
        r"drop traffic|sinkhole)\b.{0,40}\b(?:host|source|destination|"
        r"address|ip|traffic|account|service|system|endpoint|domain)\b",
        r"\btake\s+(?:the\s+)?(?:host|source|destination|address|"
        r"server|service|system)\s+(?:offline|down)\b",
        r"\b(?:cut\s+off|contain)\s+(?:the\s+)?(?:host|source|"
        r"destination|address|server|service|system)\b",
    )
    investigative_verbs = (
        "analyze", "check", "collect", "compare", "confirm", "correlate",
        "document", "examine", "identify", "inspect", "investigate",
        "monitor", "obtain", "preserve", "review", "search", "verify",
    )

    accepted = []
    seen = set()
    for item in recommendations:
        if not isinstance(item, str):
            continue
        text = " ".join(item.split())
        if len(text) < 10 or len(text) > 300:
            continue
        lowered = text.lower()
        if any(re.search(pattern, lowered) for pattern in unsafe_patterns):
            continue
        if not any(re.search(rf"\b{re.escape(verb)}\b", lowered)
                   for verb in investigative_verbs):
            continue
        key = lowered
        if key in seen:
            continue
        seen.add(key)
        accepted.append(text)
        if len(accepted) >= max_count:
            break

    return accepted or list(SAFE_RECOMMENDATIONS)


_NUM_TOKEN_RE = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
_TECHNICAL_TOKEN_MASK_RE = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b(?:ports?\s+|(?:tcp|udp)/)\d+\b"
    r"|\b[a-zA-Z]+-\d+\b",
    re.IGNORECASE,
)


def _find_unsupported_numerical_claim(text: str) -> tuple[str, str] | None:
    """Return (rule_name, sanitized_value) if text has a numerical statistical claim."""
    direct_rules = (
        (
            "count_with_unit",
            rf"\b({_NUM_TOKEN_RE})\s+(?:connections?|events?|hosts?|"
            r"destinations?|unique\s+ports?)\b",
        ),
        (
            "verb_count_with_unit",
            rf"\b(?:made|observed|has|have)\s+({_NUM_TOKEN_RE})\s+"
            r"(?:connections?|events?|hosts?|destinations?)\b",
        ),
        (
            "metric_count_rate_ratio",
            r"\b(?:connection|event|host|destination|port)\s*(?:count|"
            rf"rate|ratio)\s*(?:of|is|was|=)?\s*({_NUM_TOKEN_RE})\b",
        ),
        (
            "rate_per_minute",
            rf"\b({_NUM_TOKEN_RE})\s*(?:connections?|events?|hosts?|"
            r"destinations?)\s*(?:per\s+minute|/min)\b",
        ),
        (
            "multiplier_ratio",
            rf"\b({_NUM_TOKEN_RE})x\b",
        ),
    )
    for rule_name, pattern in direct_rules:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return rule_name, match.group(0)

    masked_text = _TECHNICAL_TOKEN_MASK_RE.sub("<TECH_TOKEN>", text)
    proximity_match = re.search(
        rf"\b(?:counts?|rates?|ratios?)\b.{{0,20}}?\b({_NUM_TOKEN_RE})\b",
        masked_text,
        re.IGNORECASE,
    )
    if proximity_match:
        return "count_rate_ratio_proximity", proximity_match.group(1)

    return None


def contains_unsupported_numerical_claim(text: str) -> bool:
    """Detect fabricated statistical claims without rejecting evidence labels."""
    return _find_unsupported_numerical_claim(text) is not None


def contains_relative_comparison_claim(text: str) -> bool:
    """Detect narrative claims that compare one network window with another."""
    patterns = (
        r"\b(?:higher|lower|elevated|increased|decreased|"
        r"rose|fell|grew|dropped|surpassed|exceeded)\b",
        r"\b(?:compared|relative)\s+(?:with|to|against)\b",
        r"\b(?:prior|previous|recent prior|earlier)\s+"
        r"(?:activity|traffic|window|period)\b",
    )
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


def _sample_items(items: list, max_items: int) -> list:
    """Select an evenly spaced representative sample from a sequence."""
    if len(items) <= max_items or max_items <= 0:
        return list(items)
    if max_items == 1:
        return [items[0]]
    step = (len(items) - 1) / (max_items - 1)
    indices = sorted({round(i * step) for i in range(max_items)})
    return [items[i] for i in indices]


def _compact_event_for_llm(event: dict) -> dict:
    """Keep only investigation-relevant fields for the reporting prompt."""
    compact = {
        "event_id": event["event_id"],
        "timestamp": event["timestamp"],
        "source_ip": event["source_ip"],
        "destination_ip": event["destination_ip"],
        "destination_port": event["destination_port"],
        "protocol": event.get("protocol"),
        "connection_state": event.get("connection_state"),
    }
    if "orig_bytes" in event:
        compact["orig_bytes"] = event["orig_bytes"]
    return compact


def _prepare_report_llm_stats(
    stats: dict,
    *,
    max_list_items: int = 25,
) -> dict:
    """Strip duplicate raw event arrays and bound huge ID/port/IP lists."""
    report_stats = {}
    for key, value in stats.items():
        if key == "tool_statistics":
            continue
        if key == "evidence_ids":
            continue
        if (
            key in ("unique_destination_ports", "unique_destination_ips")
            and isinstance(value, list)
            and len(value) > max_list_items
        ):
            report_stats[f"{key}_sample"] = _sample_items(
                value, max_list_items
            )
            report_stats["is_truncated"] = True
        else:
            report_stats[key] = value

    report_tool_stats = {}
    for name, value in stats.get("tool_statistics", {}).items():
        if not isinstance(value, dict):
            report_tool_stats[name] = value
            continue
        compact_tool = {}
        for k, v in value.items():
            if k in (
                "baseline_events",
                "current_events",
                "events",
                "evidence_ids",
                "baseline_evidence_ids",
                "current_evidence_ids",
            ):
                continue
            if (
                k in (
                    "unique_destination_ports",
                    "unique_destination_ips",
                    "unique_internal_destination_ips",
                )
                and isinstance(v, list)
                and len(v) > max_list_items
            ):
                compact_tool[f"{k}_sample"] = _sample_items(v, max_list_items)
            else:
                compact_tool[k] = v
        report_tool_stats[name] = compact_tool

    report_stats["tool_statistics"] = report_tool_stats
    return report_stats


def _is_missing_baseline_statement(text: str) -> bool:
    """Distinguish missing-baseline context statements from baseline comparisons."""
    lowered = text.lower()
    if contains_relative_comparison_claim(lowered):
        return False
    missing_cues = (
        r"\b(?:no|without|lack(?:s|ing)?|missing|unavailable|absent)\b",
        r"\bnot\s+(?:available|established|provided|present|observed)\b",
        r"\bnot\s+an\s+established\b",
    )
    return bool(re.search(r"\bbaseline\b", lowered)) and any(
        re.search(cue, lowered) for cue in missing_cues
    )


def _extract_numeric_value(matched_value: str) -> float | None:
    """Parse a numeric token (possibly comma-formatted) into float."""
    num_match = re.search(r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?", matched_value)
    if not num_match:
        return None
    try:
        return float(num_match.group(0).replace(",", ""))
    except ValueError:
        return None


def _is_supported_numerical_claim(
    rule_name: str,
    matched_value: str,
    finding_text: str,
    stats: dict,
) -> bool:
    """Check whether a numerical claim matches the verified metric for its scope/window."""
    value = _extract_numeric_value(matched_value)
    if value is None:
        return False

    lowered = finding_text.lower()
    tool_stats = stats.get("tool_statistics", {})
    traffic_stats = tool_stats.get("get_traffic_rate_statistics") or {}
    byte_stats = tool_stats.get("get_outbound_byte_statistics") or {}
    lateral_stats = tool_stats.get("get_internal_lateral_statistics") or {}
    port_stats = tool_stats.get("get_port_statistics") or {}
    host_stats = tool_stats.get("get_host_statistics") or {}
    conn_stats = tool_stats.get("get_connection_statistics") or {}

    is_baseline_ctx = bool(
        re.search(r"\b(?:baseline|preceding)\b", lowered)
    )
    is_current_ctx = bool(
        re.search(r"\bcurrent\b", lowered)
    )

    if rule_name in ("rate_per_minute",):
        candidates = []
        if is_baseline_ctx and "baseline_rate_per_minute" in traffic_stats:
            candidates.append(traffic_stats["baseline_rate_per_minute"])
        elif is_current_ctx and "current_rate_per_minute" in traffic_stats:
            candidates.append(traffic_stats["current_rate_per_minute"])
        elif "current_rate_per_minute" in traffic_stats:
            candidates.append(traffic_stats["current_rate_per_minute"])
        return any(
            c is not None and math.isclose(value, float(c), rel_tol=1e-2, abs_tol=1e-2)
            for c in candidates
        )

    if rule_name == "multiplier_ratio" or (
        rule_name in ("metric_count_rate_ratio", "count_rate_ratio_proximity")
        and re.search(r"\bratios?\b", lowered)
    ):
        candidates = [
            traffic_stats.get("rate_ratio"),
            byte_stats.get("volume_ratio"),
        ]
        return any(
            c is not None and math.isclose(value, float(c), rel_tol=1e-2, abs_tol=1e-2)
            for c in candidates
        )

    if re.search(r"\bunique\s+ports?\b|\bports?\b", matched_value.lower()) or (
        rule_name == "metric_count_rate_ratio"
        and re.search(r"\bport\s+count\b", lowered)
    ):
        candidates = [
            stats.get("unique_port_count"),
            port_stats.get("unique_port_count"),
            len(conn_stats["port_counts"]) if "port_counts" in conn_stats else None,
        ]
        return any(c is not None and float(c) == value for c in candidates)

    if re.search(r"\b(?:hosts?|destinations?)\b", matched_value.lower()) or (
        rule_name == "metric_count_rate_ratio"
        and re.search(r"\b(?:host|destination)\s+count\b", lowered)
    ):
        candidates = [
            stats.get("unique_destination_count"),
            host_stats.get("unique_destination_count"),
            lateral_stats.get("unique_internal_destination_count"),
        ]
        return any(c is not None and float(c) == value for c in candidates)

    # Connection / event counts scoped to window
    candidates = []
    if is_baseline_ctx:
        candidates.extend([
            traffic_stats.get("baseline_connections"),
            byte_stats.get("baseline_connection_count"),
        ])
    elif is_current_ctx:
        candidates.extend([
            traffic_stats.get("current_connections"),
            byte_stats.get("current_connection_count"),
            stats.get("total_connections"),
        ])
    else:
        candidates.extend([
            stats.get("total_connections"),
            port_stats.get("total_connections"),
            host_stats.get("total_connections"),
            conn_stats.get("total_connections"),
            lateral_stats.get("connection_count"),
        ])
        for state_map in (
            conn_stats.get("connection_state_counts", {}),
            lateral_stats.get("connection_state_counts", {}),
        ):
            for state_name, state_count in state_map.items():
                if re.search(rf"\b{re.escape(state_name.lower())}\b", lowered):
                    candidates.append(state_count)

    return any(c is not None and float(c) == value for c in candidates)


def _sanitize_validation_reason(exc: ValueError) -> str:
    """Return a sanitized validation reason without exposing IPs, IDs, or raw text."""
    msg = str(exc)
    lowered = msg.lower()
    if "llm returned no investigation findings" in lowered:
        return "empty_llm_findings"
    if "unsupported numerical claims" in lowered:
        detail = re.search(r"\(rule=[a-z0-9_]+,\s*value=[^)]+\)", msg)
        return (
            f"unsupported_numerical_claim{detail.group(0)}"
            if detail
            else "unsupported_numerical_claim"
        )
    if "incorrect duration" in lowered:
        return "duration_claim_mismatch"
    if "baseline finding does not cite baseline evidence" in lowered:
        return "baseline_citation_mismatch"
    if "current-period finding does not cite current evidence" in lowered:
        return "current_citation_mismatch"
    if "unknown evidence ids:" in lowered:
        return "unknown_finding_evidence"
    if "every finding must cite evidence ids" in lowered:
        return "missing_finding_evidence"
    if "investigation finding cannot be empty" in lowered:
        return "empty_finding_text"
    return "validation_error"


def _validate_draft_findings(
    draft: NetworkDraft,
    *,
    alert_type: str,
    valid_ids: set[str],
    baseline_ids: set[str],
    current_ids: set[str],
    verified_span: float | int | None,
    stats: dict | None = None,
) -> list[EvidenceFinding]:
    """Validate LLM-generated findings against evidence and deterministic stats."""
    if not draft.findings:
        raise ValueError("LLM returned no investigation findings")

    stats = stats or {}
    retained_findings = []
    deferred_error: ValueError | None = None
    duration_pattern = re.compile(
        r"(?<!\w)(\d+(?:\.\d+)?)"
        r"[\s-]*(?:seconds?|secs?)\b",
        re.IGNORECASE,
    )
    current_context_pattern = re.compile(
        r"\bcurrent\s+(?:window|period|traffic|activity|connections?|"
        r"rates?|bytes?|interval)\b",
        re.IGNORECASE,
    )

    for finding in draft.findings:
        if not finding.text.strip():
            raise ValueError("Investigation finding cannot be empty")

        if not finding.evidence_ids:
            raise ValueError("Every finding must cite evidence IDs")

        unknown = set(finding.evidence_ids) - valid_ids
        if unknown:
            raise ValueError(f"Unknown evidence IDs: {sorted(unknown)}")

        if (
            alert_type in ("possible_exfiltration", "unusual_traffic")
            and contains_relative_comparison_claim(finding.text)
        ):
            continue

        finding_text = finding.text.lower()
        finding_error: ValueError | None = None

        if "baseline" in finding_text and not _is_missing_baseline_statement(
            finding_text
        ):
            if not (set(finding.evidence_ids) & baseline_ids):
                finding_error = ValueError(
                    "Baseline finding does not cite baseline evidence. "
                    f"Finding: {finding.text!r}. "
                    f"Evidence IDs: {finding.evidence_ids!r}"
                )

        if finding_error is None and current_context_pattern.search(finding_text):
            if not (set(finding.evidence_ids) & current_ids):
                finding_error = ValueError(
                    "Current-period finding does not cite current evidence"
                )

        if finding_error is None and verified_span is not None:
            for duration in duration_pattern.findall(finding.text):
                dur_val = float(duration)
                is_span_match = math.isclose(
                    dur_val, float(verified_span), rel_tol=1e-2, abs_tol=0.5
                )
                is_five_min_window = dur_val == 300.0 and bool(
                    re.search(r"\b(?:window|period|interval)\b", finding_text)
                )
                if not (is_span_match or is_five_min_window):
                    finding_error = ValueError(
                        "LLM finding contains an incorrect duration: "
                        f"{duration} seconds; "
                        f"verified duration is {verified_span} seconds"
                    )
                    break

        if finding_error is None:
            numerical_match = _find_unsupported_numerical_claim(finding.text)
            if numerical_match is not None:
                rule_name, matched_value = numerical_match
                if not _is_supported_numerical_claim(
                    rule_name, matched_value, finding.text, stats
                ):
                    finding_error = ValueError(
                        "LLM finding contains unsupported numerical claims "
                        f"(rule={rule_name}, value={matched_value})"
                    )

        if finding_error is not None:
            if deferred_error is None:
                deferred_error = finding_error
            continue

        retained_findings.append(finding)

    if not retained_findings and deferred_error is not None:
        raise deferred_error

    return retained_findings


def _build_report_system_prompt(alert_type: str) -> str:
    """Build a concise, scenario-scoped system prompt for report generation."""
    base_prompt = (
        "You are a read-only Network Security Investigator. "
        "Analyze the supplied event samples and Python-calculated statistics. "
        "The alert type is an investigation hint, not proof. "
        "Every finding must cite valid event IDs from the supplied samples. "
        "You MUST return at least one non-empty finding in findings "
        "whenever events are provided; describe the observed connection "
        "behavior qualitatively and cite sample event_ids. "
        "If you mention counts, rates, ratios, or durations, use only the "
        "exact Python-calculated statistics for the corresponding scope. "
        "Never invent timestamps, durations, counts, connection states, or evidence. "
        "Do not claim confirmed compromise, exploitation, or malicious intent "
        "without supporting evidence. "
        "State relevant missing investigation context and recommend "
        "non-destructive investigation steps, never automatic remediation. "
        "Interpret Zeek connection_state values accurately: "
        "S0 means a connection attempt with no reply (not proof of rejection or "
        "closed ports); S1 means established without observed termination; "
        "SF means normal TCP establishment and termination (not proof of "
        "application-level success); REJ means the connection was rejected. "
        "Destination ports suggest possible services but do not verify "
        "application protocols (e.g., port 443 does not prove HTTPS)."
    )
    scenario_guidance = {
        "lateral_movement": (
            " For lateral_movement alerts, describe only observed internal "
            "SMB/RDP connection behavior. Do not claim successful authentication, "
            "remote execution, credential theft, or confirmed lateral movement "
            "from connection metadata alone."
        ),
        "normal_traffic": (
            " For normal_traffic alerts, describe observed connections factually "
            "and acknowledge uncertainty. Do not label activity as confirmed "
            "benign, safe, clean, or harmless from connection metadata alone."
        ),
        "possible_exfiltration": (
            " For possible_exfiltration alerts, describe observed connection "
            "behavior only and do not compare current vs. baseline volume in "
            "narrative findings; Python adds the verified outbound byte comparison."
        ),
        "unusual_traffic": (
            " For unusual_traffic alerts, focus on behavioral interpretation "
            "and uncertainty without comparing current vs. baseline rates in "
            "narrative findings; Python adds the verified rate comparison."
        ),
    }
    return base_prompt + scenario_guidance.get(alert_type, "")


def build_network_report(
    alert_id: str,
    events: list[dict],
    stats: dict,
    alert_type: str = "network",
    baseline_events: list[dict] | None = None,
) -> InvestigationResultSchema:
    """Generate a structured report for network investigations."""

    if not events:
        raise ValueError(
            "Cannot build a completed report without evidence"
        )

    baseline_events = baseline_events or []

    valid_ids = {
        event["event_id"]
        for event in events
    } | {
        event["event_id"]
        for event in baseline_events
    }

    llm = build_network_llm()

    provider = os.getenv("NETWORK_LLM_PROVIDER", "groq").lower()
    try:
        if provider == "groq":
            structured_llm = llm.with_structured_output(
                NetworkDraft,
                method="json_schema",
                strict=True,
            )
        else:
            structured_llm = llm.with_structured_output(NetworkDraft)
    except (TypeError, NotImplementedError):
        structured_llm = llm.with_structured_output(NetworkDraft)
    # Keep complete evidence in final output, but supply bounded,
    # deduplicated summaries and representative samples to the reporting model.
    report_stats = _prepare_report_llm_stats(stats)
    sampled_events = [
        _compact_event_for_llm(event)
        for event in _sample_items(events, 40)
    ]
    sampled_baseline_events = [
        _compact_event_for_llm(event)
        for event in _sample_items(baseline_events, 20)
    ]

    traffic_stats = (
        stats.get("tool_statistics", {}).get(
            "get_traffic_rate_statistics"
        )
    )

    baseline_ids = {
        event["event_id"]
        for event in baseline_events
    }
    if traffic_stats:
        baseline_ids.update(
            traffic_stats.get("baseline_evidence_ids", [])
        )

    current_ids = {
        event["event_id"]
        for event in events
    }
    if traffic_stats:
        current_ids.update(
            traffic_stats.get("current_evidence_ids", [])
        )

    verified_span = stats.get("observed_span_seconds")
    system_prompt = _build_report_system_prompt(alert_type)
    user_payload = {
        "alert_id": alert_id,
        "alert_type": alert_type,
        "events": sampled_events,
        "baseline_events": sampled_baseline_events,
        "statistics": report_stats,
        "sample_metadata": {
            "total_current_events": len(events),
            "supplied_current_samples": len(sampled_events),
            "total_baseline_events": len(baseline_events),
            "supplied_baseline_samples": len(sampled_baseline_events),
            "note": (
                "Representative samples only; complete evidence and exact "
                "statistics are preserved in Python. Only cite event_ids "
                "present in the supplied samples."
            ),
        },
    }

    retry_instruction = ""
    retained_findings = []
    attempt1_findings_count = None
    attempt1_reason = None
    for attempt in range(2):
        prompt_messages = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=json.dumps(user_payload)),
        ]
        if retry_instruction:
            prompt_messages.append(HumanMessage(content=retry_instruction))
        try:
            draft = structured_llm.invoke(prompt_messages)
        except Exception as exc:
            if (
                attempt == 0
                and _is_structured_output_validation_error(exc)
            ):
                attempt1_findings_count = 0
                attempt1_reason = "structured_output_validation_error"
                retry_instruction = (
                    "Your previous response could not be parsed. Return valid "
                    "JSON matching the NetworkDraft schema with at least one "
                    "non-empty, evidence-supported finding."
                )
                continue
            raise NetworkLLMError(
                "Network report LLM request failed"
            ) from exc

        if alert_type == "normal_traffic":
            retained_findings = []
            break

        try:
            retained_findings = _validate_draft_findings(
                draft,
                alert_type=alert_type,
                valid_ids=valid_ids,
                baseline_ids=baseline_ids,
                current_ids=current_ids,
                verified_span=verified_span,
                stats=stats,
            )
            break
        except ValueError as exc:
            if attempt == 0:
                attempt1_findings_count = len(draft.findings)
                attempt1_reason = _sanitize_validation_reason(exc)
                retry_instruction = (
                    "Previous output failed validation ("
                    f"{attempt1_reason}). "
                    "You MUST return at least one non-empty finding in findings "
                    "describing the observed network behavior qualitatively, "
                    "citing only supplied sample event_ids, and avoiding "
                    "unverified counts or durations."
                )
                continue
            if attempt1_reason is not None:
                raise ValueError(
                    f"{exc} [attempt1_findings={attempt1_findings_count}, "
                    f"attempt1_reason={attempt1_reason}]"
                ) from exc
            raise

    draft.findings = retained_findings
    valid_llm_findings = list(retained_findings)

    # Build evidence from retrieved network events
    evidence = [
        {
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "source_ip": event["source_ip"],
            "destination_ip": event["destination_ip"],
            "destination_port": event["destination_port"],
            "protocol": event.get("protocol"),
            "connection_state": event.get(
                "connection_state"
            ),
            "evidence_scope": "baseline",
        }
        for event in baseline_events
    ] + [
        {
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "source_ip": event["source_ip"],
            "destination_ip": event["destination_ip"],
            "destination_port": event["destination_port"],
            "protocol": event.get("protocol"),
            "connection_state": event.get(
                "connection_state"
            ),
            "evidence_scope": (
                "current"
                if alert_type == "unusual_traffic"
                else event.get(
                    "_evidence_scope",
                    "investigation_window",
                )
            ),
        }
        for event in events
    ]

    findings = [
        finding.text
        for finding in draft.findings
    ]

    if traffic_stats:
        baseline_count = traffic_stats["baseline_connections"]
        current_count = traffic_stats["current_connections"]
        baseline_rate = traffic_stats["baseline_rate_per_minute"]
        current_rate = traffic_stats["current_rate_per_minute"]
        rate_ratio = traffic_stats["rate_ratio"]

        ratio_text = (
            f"{rate_ratio:.15g}"
            if rate_ratio is not None
            else "unavailable because the baseline is zero"
        )
        comparison_ids = list(dict.fromkeys(
            traffic_stats.get("baseline_evidence_ids", [])
            + traffic_stats.get("current_evidence_ids", [])
        ))

        deterministic_finding = (
            "Verified short-term traffic comparison: the preceding "
            f"5-minute window has {baseline_count} connections "
            f"and a rate of {baseline_rate:.15g} connections per minute; "
            f"the current 5-minute window has {current_count} connections "
            f"and a rate of {current_rate:.15g} connections per minute; "
            f"the rate ratio is {ratio_text}. "
            "This is an adjacent-window comparison, not an established "
            "historical baseline."
        )
        findings.append(deterministic_finding)

        draft.findings.append(
            EvidenceFinding(
                text=deterministic_finding,
                evidence_ids=comparison_ids,
            )
        )

    byte_stats = stats.get("tool_statistics", {}).get(
        "get_outbound_byte_statistics"
    )

    if byte_stats is not None:
        baseline_bytes = byte_stats["baseline_outbound_bytes"]
        current_bytes = byte_stats["current_outbound_bytes"]
        volume_ratio = byte_stats["volume_ratio"]
        complete_data = byte_stats["complete_byte_data"]

        comparison_ids = list(dict.fromkeys(
            byte_stats["baseline_evidence_ids"]
            + byte_stats["current_evidence_ids"]
        ))

        if complete_data:
            ratio_text = (
                f"{volume_ratio:.15g}x"
                if volume_ratio is not None
                else "unavailable because the baseline is zero"
            )

            comparison_text = (
                "Verified outbound traffic comparison: "
                f"the preceding 5-minute window recorded "
                f"{baseline_bytes} originator bytes; "
                f"the current 5-minute window recorded "
                f"{current_bytes} originator bytes; "
                f"the volume ratio is {ratio_text}. "
                "This is a short-term comparison, "
                "not proof of data exfiltration."
            )
        else:
            comparison_text = (
                "Outbound byte data is incomplete. "
                f"Known baseline bytes: {baseline_bytes}; "
                f"known current bytes: {current_bytes}. "
                "A reliable volume ratio cannot be calculated. "
                "Missing byte values must not be treated as zero."
            )

        findings.append(comparison_text)

        draft.findings.append(
            EvidenceFinding(
                text=comparison_text,
                evidence_ids=comparison_ids,
            )
        )

    if not valid_llm_findings and alert_type != "normal_traffic":
        fallback_ids = []
        fallback_text = None
        fallback_added = False

        if traffic_stats:
            fallback_ids = list(dict.fromkeys(
                traffic_stats.get("baseline_evidence_ids", [])
                + traffic_stats.get("current_evidence_ids", [])
            ))
            fallback_text = (
                "The observed traffic warrants further investigation."
            )
        elif byte_stats is not None:
            fallback_ids = list(dict.fromkeys(
                byte_stats["baseline_evidence_ids"]
                + byte_stats["current_evidence_ids"]
            ))
            fallback_text = (
                "The observed network activity warrants further "
                "investigation."
            )

        if fallback_text and fallback_ids:
            findings.append(fallback_text)
            draft.findings.append(
                EvidenceFinding(
                    text=fallback_text,
                    evidence_ids=fallback_ids,
                )
            )
            fallback_added = True

        if not fallback_added:
            raise ValueError(
                "LLM returned no valid investigation findings"
            )

    lateral_stats = stats.get("tool_statistics", {}).get(
        "get_internal_lateral_statistics"
    )

    if lateral_stats is not None:
        destination_count = lateral_stats[
            "unique_internal_destination_count"
        ]
        connection_count = lateral_stats["connection_count"]
        destination_ips = lateral_stats[
            "unique_internal_destination_ips"
        ]
        port_counts = lateral_stats["destination_port_counts"]
        state_counts = lateral_stats["connection_state_counts"]
        evidence_ids = lateral_stats["evidence_ids"]

        destination_text = ", ".join(destination_ips)

        port_text = ", ".join(
            f"TCP/{port}: {count}"
            for port, count in sorted(port_counts.items())
        )

        state_text = ", ".join(
            f"{state}: {count}"
            for state, count in sorted(state_counts.items())
        ) or "none observed"

        lateral_finding = (
            "Verified internal SMB/RDP activity: "
            f"{connection_count} connections to "
            f"{destination_count} distinct internal destinations "
            f"({destination_text}). "
            f"Destination port counts: {port_text}. "
            f"Connection state counts: {state_text}. "
            "These observations may warrant investigation, "
            "but do not establish successful authentication, "
            "remote execution, or confirmed lateral movement."
        )

        findings.append(lateral_finding)

        draft.findings.append(
            EvidenceFinding(
                text=lateral_finding,
                evidence_ids=evidence_ids,
            )
        )

    if alert_type == "normal_traffic":
        # Use a deterministic conclusion instead of an
        # LLM interpretation that may overstate certainty.
        findings.clear()
        draft.findings.clear()

        normal_finding = (
            "The observed network events are insufficient "
            "to establish malicious activity or confirm "
            "that the traffic is benign. "
            "Destination ports and connection states alone "
            "do not verify application-layer behavior, "
            "authorization, or endpoint security. "
            "Additional endpoint, authentication, and "
            "network context is needed for a conclusion."
        )

        findings.append(normal_finding)

        draft.findings.append(
            EvidenceFinding(
                text=normal_finding,
                evidence_ids=[
                    event["event_id"]
                    for event in events
                ],
            )
        )

    required_context = [
        "Historical network traffic baseline",
        "Authorized scanning or maintenance context",
        "Related firewall or endpoint evidence",
    ]

    missing_evidence = list(dict.fromkeys(
        draft.missing_evidence + required_context
    ))

    recommended_actions = validate_recommended_actions(
        draft.recommended_actions
    )

    return InvestigationResultSchema(
        result_id=f"RES-NET-{uuid4().hex[:8]}",
        alert_id=alert_id,
        agent_id="network_agent",
        status="completed",
        findings=findings,
        evidence=evidence,
        confidence=draft.confidence,
        recommended_actions=recommended_actions,
        details={
            "investigation_type": alert_type,
            **stats,
            "missing_evidence": missing_evidence,
            "finding_evidence_refs": [
                finding.model_dump()
                for finding in draft.findings
            ],
        },
    )