import pytest
from app.modules.agents.web.data.alerts import DUMMY_ALERTS
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
from app.modules.agents.web.services.confidence import (
    EvidenceStrength,
    calculate_confidence,
)
from app.modules.agents.web.services.evidence import build_evidence
from app.modules.agents.web.services.investigation import (
    build_investigation_result,
)


def test_calculate_confidence():
    result = calculate_confidence([
        EvidenceStrength.WEAK,
        EvidenceStrength.STRONG,
    ])

    assert result == 0.72


def test_calculate_confidence_empty():
    assert calculate_confidence([]) == 0.0


def test_calculate_confidence_invalid_strength():
    with pytest.raises(ValueError):
        calculate_confidence(["invalid"])


def test_build_evidence():
    events = [DUMMY_HTTP_EVENTS[0]]

    result = build_evidence(events)

    assert len(result) == 1
    assert result[0]["event_id"] == events[0]["event_id"]
    assert "request" in result[0]
    assert "response" in result[0]


def test_build_evidence_ignores_malformed_events():
    result = build_evidence([
        None,
        {"event_id": "WEB-EVENT-TEST"},
    ])

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-TEST"


def test_build_evidence_invalid_input():
    with pytest.raises(ValueError):
        build_evidence("not a list")


def test_build_investigation_result():
    alert = DUMMY_ALERTS[0]

    result = build_investigation_result(
        alert=alert,
        findings=["SQL_INJECTION_ATTEMPT"],
        events=[DUMMY_HTTP_EVENTS[0]],
        evidence_strengths=[EvidenceStrength.STRONG],
        recommended_actions=["Review suspicious request"],
        details={"attack_type": "SQL_INJECTION"},
    )

    assert result.alert_id == alert.alert_id
    assert result.agent_id == "WEB"
    assert result.status == "COMPLETED"
    assert result.findings == ["SQL_INJECTION_ATTEMPT"]
    assert result.confidence == 0.6
    assert len(result.evidence) == 1
    assert result.details["attack_type"] == "SQL_INJECTION"


def test_build_investigation_result_invalid_alert():
    with pytest.raises(ValueError):
        build_investigation_result(
            alert="invalid",
            findings=[],
            events=[],
            evidence_strengths=[],
        )
