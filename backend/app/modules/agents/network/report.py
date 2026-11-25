import json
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


def contains_unsupported_numerical_claim(text: str) -> bool:
    """Detect fabricated statistical claims without rejecting evidence labels."""
    statistical_patterns = (
        r"\b\d+(?:\.\d+)?\s+(?:connections?|events?|hosts?|"
        r"destinations?|unique\s+ports?)\b",
        r"\b(?:made|observed|has|have)\s+\d+(?:\.\d+)?\s+"
        r"(?:connections?|events?|hosts?|destinations?)\b",
        r"\b(?:connection|event|host|destination|port)\s*(?:count|"
        r"rate|ratio)\s*(?:of|is|was|=)?\s*\d+(?:\.\d+)?\b",
        r"\b(?:counts?|rates?|ratios?)\b.{0,20}\b\d+(?:\.\d+)?\b",
        r"\b\d+(?:\.\d+)?\s*(?:connections?|events?|hosts?|"
        r"destinations?)\s*(?:per\s+minute|/min)\b",
        r"\b\d+(?:\.\d+)?x\b",
    )
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in statistical_patterns
    )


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
    # Keep complete evidence in final output, but remove duplicate raw events
    # from the statistics supplied to the reporting model.
    report_stats = dict(stats)
    report_tool_stats = {
        name: dict(value)
        for name, value in stats.get("tool_statistics", {}).items()
    }
    if "get_traffic_rate_statistics" in report_tool_stats:
        traffic = report_tool_stats["get_traffic_rate_statistics"]
        traffic.pop("baseline_events", None)
        traffic.pop("current_events", None)
    report_stats["tool_statistics"] = report_tool_stats

    for attempt in range(2):
        try:
            draft = structured_llm.invoke([
                SystemMessage(content=(
                    "You are a read-only Network Security Investigator. "
                    "Analyze the supplied events and statistics. "
                    "The alert type is an investigation hint, not proof. "
                    "Recognize different patterns such as port scans "
                    "and host scans, but do not assume malicious intent. "
                    "Every finding must cite valid event IDs. "
                    "Use the provided calculated statistics exactly. "
                    "Never invent timestamps, durations, counts, "
                    "connection states, or evidence. "
                    "S0 indicates that no reply was observed. "
                    "Do not claim confirmed compromise or exploitation "
                    "without supporting evidence. "
                    "State relevant missing investigation context. "
                    "Recommend investigation, not automatic remediation. "
                    "Do not repeat numerical statistics in your findings. "
                    "Do not state connection counts, host counts, port counts, "
                    "or time durations in findings. "
                    "These verified facts are already provided separately "
                    "in the structured report details. "
                    "Do not invent or recalculate numerical values. "
                    "For lateral_movement alerts, describe only "
                    "observed internal SMB/RDP connection behavior. "
                    "Explain connection states accurately: SF indicates "
                    "normal establishment and termination, S0 indicates "
                    "no reply was observed, and REJ indicates rejection. "
                    "Do not claim successful authentication, remote "
                    "execution, credential theft, or confirmed lateral "
                    "movement from connection metadata alone. "
                    "Do not invent or repeat destination counts, port "
                    "counts, or state counts in narrative findings. "
                    "Python provides verified statistics separately. "
                    "For normal_traffic alerts, describe the observed "
                    "connections factually and acknowledge uncertainty. "
                    "The absence of obvious attack indicators in the "
                    "provided network events is not proof of safety. "
                    "Do not label activity as confirmed benign, safe, "
                    "clean, or harmless based only on connection metadata. "
                    "Do not invent malicious behavior, compromise, "
                    "or exfiltration without supporting evidence. "
                    "If evidence is insufficient, explicitly state that "
                    "the available data does not establish malicious activity. "
                    "Identify missing context needed for a stronger conclusion. "
                    "Destination ports suggest possible services but do "
                    "not verify application protocols. Do not identify "
                    "a DNS query, TLS session, or HTTPS request without "
                    "application-layer evidence. Do not describe UDP "
                    "traffic as an established TCP-style connection. "
                    "Explicitly state that the observed evidence is "
                    "insufficient to establish malicious activity or "
                    "confirm that the traffic is benign. "
                    "For possible_exfiltration alerts, describe observed "
                    "connection behavior only. Do not compare current traffic "
                    "with baseline traffic in narrative findings. "
                    "Do not describe traffic volume as higher or lower than "
                    "the preceding window, and do not use elevated, increased, "
                    "decreased, compared-with, or relative-to language. "
                    "Python adds the verified outbound "
                    "byte comparison separately to the final report. "
                    "For unusual_traffic alerts, do not report baseline, "
                    "current, or ratio numbers in narrative findings; "
                    "do not describe the current window as higher, lower, "
                    "increased, decreased, elevated, or relative to baseline. "
                    "the verified deterministic comparison is added separately "
                    "to the final report. "
                    "Focus findings on evidence-grounded behavioral "
                    "interpretation and uncertainty. "
                    "Interpret Zeek connection_state values accurately: "
                    "S0 means a connection attempt was observed with no reply. "
                    "Never interpret S0 as proof that the destination "
                    "rejected connections or had no listening services. "
                    "An explicit rejection requires supporting evidence "
                    "such as a REJ connection state. "
                    "S1 means a connection was established but its termination "
                    "was not observed. "
                    "SF means normal establishment and termination. "
                    "REJ means the connection attempt was rejected. "
                    "Do not describe S1 as an unanswered SYN or a failed handshake. "
                    "Do not infer firewall blocking, service availability, "
                    "or malicious intent without supporting evidence. "
                    "The preceding five-minute window is only a short-term "
                    "comparison, not an established normal traffic baseline. "
                    "Do not infer application protocols solely from port numbers. "
                    "For example, TCP port 443 does not prove HTTPS traffic. "
                    "Describe connection state SF as normal TCP establishment "
                    "and termination, not proof of application-level success. "
                    "Do not label a traffic increase as malicious without "
                    "additional supporting evidence. "
                )),
                HumanMessage(content=json.dumps({
                    "alert_id": alert_id,
                    "alert_type": alert_type,
                    "events": events,
                    "baseline_events": baseline_events,
                    "statistics": report_stats,
                }))
            ])
            break
        except Exception as exc:
            if (
                attempt == 0
                and _is_structured_output_validation_error(exc)
            ):
                continue
            raise NetworkLLMError(
                "Network report LLM request failed"
            ) from exc

    if not draft.findings:
        raise ValueError(
            "LLM returned no investigation findings"
        )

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

    retained_findings = []
    for finding in draft.findings:
        if not finding.text.strip():
            raise ValueError(
                "Investigation finding cannot be empty"
            )

        if not finding.evidence_ids:
            raise ValueError(
                "Every finding must cite evidence IDs"
            )

        unknown = (
            set(finding.evidence_ids) - valid_ids
        )


        if unknown:
            raise ValueError(
                f"Unknown evidence IDs: {sorted(unknown)}"
            )

        if (
            alert_type in (
                "possible_exfiltration",
                "unusual_traffic",
            )
            and contains_relative_comparison_claim(finding.text)
        ):
            continue

        retained_findings.append(finding)

    for finding in retained_findings:
        finding_text = finding.text.lower()
        if "baseline" in finding_text:
            if not (set(finding.evidence_ids) & baseline_ids):
                raise ValueError(
                    "Baseline finding does not cite baseline evidence. "
                    f"Finding: {finding.text!r}. "
                    f"Evidence IDs: {finding.evidence_ids!r}"
                )
        if "current" in finding_text:
            if not (set(finding.evidence_ids) & current_ids):
                raise ValueError(
                    "Current-period finding does not cite current evidence"
                )

    # Check duration claims against Python-calculated statistics
    verified_span = stats.get("observed_span_seconds")

    if verified_span is not None:
        duration_pattern = re.compile(
            r"(?<!\w)(\d+(?:\.\d+)?)"
            r"[\s-]*(?:seconds?|secs?)\b",
            re.IGNORECASE,
        )

        for finding in retained_findings:
            durations = duration_pattern.findall(finding.text)

            for duration in durations:
                if float(duration) != float(verified_span):
                    raise ValueError(
                        "LLM finding contains an incorrect duration: "
                        f"{duration} seconds; "
                        f"verified duration is {verified_span} seconds"
                    )

    for finding in retained_findings:
        if contains_unsupported_numerical_claim(finding.text):
            raise ValueError(
                "LLM finding contains unsupported numerical claims"
            )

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

    if not valid_llm_findings:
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