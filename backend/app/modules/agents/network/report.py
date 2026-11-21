import re

import json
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

def build_network_report(
    alert_id: str,
    events: list[dict],
    stats: dict,
    alert_type: str = "network",
) -> InvestigationResultSchema:
    """Generate a structured report for network investigations."""

    if not events:
        raise ValueError(
            "Cannot build a completed report without evidence"
        )

    valid_ids = {
        event["event_id"]
        for event in events
    }

    llm = build_network_llm()

    structured_llm = llm.with_structured_output(
        NetworkDraft,
        method="json_schema",
        strict=True,
    )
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
                "Focus findings on evidence-grounded behavioral "
                "interpretation and uncertainty. "
                "Interpret Zeek connection_state values accurately: "
                "S0 means a connection attempt was observed with no reply. "
                "S1 means a connection was established but its termination "
                "was not observed. "
                "SF means normal establishment and termination. "
                "REJ means the connection attempt was rejected. "
                "Do not describe S1 as an unanswered SYN or a failed handshake. "
                "Do not infer firewall blocking, service availability, "
                "or malicious intent without supporting evidence. "
                "For unusual_traffic investigations, when verified traffic "
                "rate statistics are available, explicitly compare the "
                "baseline and current connection counts, rates per minute, "
                "and rate ratio in the findings. "
                "Copy these numerical values exactly from the verified "
                "tool statistics; do not calculate or invent new values. "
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
                "statistics": stats,
            }))
        ])
    except Exception as exc:
        raise NetworkLLMError(
            "Network report LLM request failed"
        ) from exc

    if not draft.findings:
        raise ValueError(
            "LLM returned no investigation findings"
        )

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

    # Check duration claims against Python-calculated statistics
    verified_span = stats.get("observed_span_seconds")

    if verified_span is not None:
        duration_pattern = re.compile(
            r"(?<!\w)(\d+(?:\.\d+)?)"
            r"[\s-]*(?:seconds?|secs?)\b",
            re.IGNORECASE,
        )

        for finding in draft.findings:
            durations = duration_pattern.findall(finding.text)

            for duration in durations:
                if float(duration) != float(verified_span):
                    raise ValueError(
                        "LLM finding contains an incorrect duration: "
                        f"{duration} seconds; "
                        f"verified duration is {verified_span} seconds"
                    )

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
        }
        for event in events
    ]

    required_context = [
        "Historical network traffic baseline",
        "Authorized scanning or maintenance context",
        "Related firewall or endpoint evidence",
    ]

    missing_evidence = list(dict.fromkeys(
        draft.missing_evidence + required_context
    ))

    # Safe read-only recommendations for the MVP.
    # Do not execute response actions automatically.
    safe_recommendations = [
        "Review whether the observed activity is authorized.",
        "Correlate the network findings with other security logs.",
        "Review related events before proposing a response action.",
    ]

    return InvestigationResultSchema(
        result_id=f"RES-NET-{uuid4().hex[:8]}",
        alert_id=alert_id,
        agent_id="network_agent",
        status="completed",
        findings=[
            finding.text
            for finding in draft.findings
        ],
        evidence=evidence,
        confidence=draft.confidence,
        recommended_actions=safe_recommendations,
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