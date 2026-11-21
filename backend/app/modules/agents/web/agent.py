
import re
from typing import Any

from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema

from app.modules.agents.web.analyzers.sqli import analyze_sqli
from app.modules.agents.web.analyzers.xss import analyze_xss
from app.modules.agents.web.analyzers.path_traversal import analyze_path_traversal
from app.modules.agents.web.analyzers.lfi import analyze_lfi
from app.modules.agents.web.analyzers.http_behavior import analyze_http_behavior

from app.modules.agents.web.services.investigation import (
    build_investigation_result,
)
from app.modules.agents.web.services.evidence import build_evidence
from app.modules.agents.web.services.llm_investigation import (
    generate_web_investigation,
)


ANALYZERS = {
    "SQLI": analyze_sqli,
    "SQL_INJECTION": analyze_sqli,
    "XSS": analyze_xss,
    "PATH_TRAVERSAL": analyze_path_traversal,
    "LFI": analyze_lfi,
    "LOCAL_FILE_INCLUSION": analyze_lfi,
    "HTTP_BEHAVIOR": analyze_http_behavior,
}

ALL_ANALYZERS = [
    analyze_sqli,
    analyze_xss,
    analyze_path_traversal,
    analyze_lfi,
    analyze_http_behavior,
]


def _normalize_alert_type(alert: AlertSchema) -> str:
    values = [
        alert.rule_type,
        alert.alert_type,
    ]

    return " ".join(
        str(value).upper().replace("-", "_").replace(" ", "_")
        for value in values
        if value
    )


def _select_analyzers(alert: AlertSchema) -> list:
    alert_type = _normalize_alert_type(alert)

    selected = []

    for analyzer_name, analyzer_function in ANALYZERS.items():
        pattern = rf"(?<![A-Z0-9]){re.escape(analyzer_name)}(?![A-Z0-9])"

        if (
            re.search(pattern, alert_type)
            and analyzer_function not in selected
        ):
            selected.append(analyzer_function)

    if not selected:
        return ALL_ANALYZERS.copy()

    return selected


def _get_analyzer_name(analyzer) -> str:
    return next(
        name
        for name, function in ANALYZERS.items()
        if function is analyzer
    )


def _collect_matched_events(analyzer_events: list[dict]) -> tuple:
    events_with_id = {}
    events_without_id = []

    for event in analyzer_events:
        if not isinstance(event, dict):
            continue

        event_id = event.get("event_id")

        if isinstance(event_id, str) and event_id:
            events_with_id[event_id] = event
        elif event not in events_without_id:
            events_without_id.append(event)

    matched_events = (
        list(events_with_id.values()) + events_without_id
    )

    return matched_events


def investigate_web_alert(
    alert: AlertSchema,
    events: list[dict[str, Any]],
) -> InvestigationResultSchema:

    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    selected_analyzers = _select_analyzers(alert)

    analyzer_events = []
    all_findings = []
    all_evidence_strengths = []
    analyzer_results = {}

    # Step 1: Run the selected analyzers.
    for analyzer in selected_analyzers:
        result = analyzer(events)

        analyzer_name = _get_analyzer_name(analyzer)

        analyzer_results[analyzer_name] = {
            "findings": result["findings"],
            "details": result["details"],
            "evidence_strengths": [
                getattr(strength, "value", str(strength))
                for strength in result["evidence_strengths"]
            ],
        }

        analyzer_events.extend(result["events"])

        for finding in result["findings"]:
            if finding not in all_findings:
                all_findings.append(finding)

        all_evidence_strengths.extend(
            result["evidence_strengths"]
        )

    # Step 2: Collect unique matched events.
    matched_events = _collect_matched_events(analyzer_events)

    # Step 3: Prepare sanitized evidence once.
    evidence = build_evidence(matched_events)

    recommended_actions = []
    llm_details = {
        "status": "SKIPPED",
    }

    status = "COMPLETED"

    # Step 4: Run the LLM only when findings and evidence exist.
    if all_findings and evidence:
        try:
            llm_result = generate_web_investigation(
                alert=alert,
                analyzer_results={
                    "analyzers": analyzer_results,
                    "evidence": evidence,
                },
            )

            recommended_actions = llm_result["recommended_actions"]

            llm_details = {
                "status": "COMPLETED",
                "summary": llm_result["summary"],
                "attack_assessment": llm_result["attack_assessment"],
                "attack_chain": llm_result["attack_chain"],
                "limitations": llm_result["limitations"],
            }

        except Exception:
            # Keep rule-based results if the LLM fails.
            status = "PARTIAL"

            llm_details = {
                "status": "FAILED",
                "error": "LLM investigation could not be completed.",
            }

    # Step 5: Build the final investigation result.
    return build_investigation_result(
        alert=alert,
        findings=all_findings,
        events=matched_events,
        evidence_strengths=all_evidence_strengths,
        recommended_actions=recommended_actions,
        details={
            "selected_analyzers": [
                analyzer.__name__
                for analyzer in selected_analyzers
            ],
            "analyzer_results": analyzer_results,
            "llm_investigation": llm_details,
        },
        status=status,
        evidence=evidence,
    )
