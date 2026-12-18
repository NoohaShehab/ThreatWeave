from datetime import datetime, timezone

import pytest

from app.modules.agents.os_agent.agent import (
    OSDraft,
    OSFinding,
    _relevant_evidence,
    _validate_findings,
)
from app.schemas.alerts import AlertSchema, Source, Target


def _make_os_alert(**overrides) -> AlertSchema:
    base = {
        "alert_id": "OS-ALT-1",
        "rule_id": "RULE-OS-1",
        "rule_type": "os_agent",
        "alert_type": "ssh_brute_force",
        "severity": "high",
        "timestamp": datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        "source": Source(ip="198.51.100.55"),
        "target": Target(ip="10.0.0.10", asset="linux-01"),
        "evidence": [],
        "details": {},
    }
    base.update(overrides)
    return AlertSchema(**base)


def _make_os_event(event_id: str, **overrides) -> dict:
    base = {
        "event_id": event_id,
        "timestamp": "2026-12-17T12:00:00+00:00",
        "host": "linux-01",
        "event_type": "process_execution",
        "username": "alice",
        "source_ip": None,
        "pid": None,
        "ppid": None,
        "session_id": None,
        "process_name": "bash",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Test 5: _relevant_evidence()
# ---------------------------------------------------------------------------


def test_relevant_evidence_returns_empty_when_no_seed_matches():
    evidence = [
        _make_os_event("e1", source_ip="203.0.113.99", username="bob"),
    ]
    assert _relevant_evidence(evidence, "198.51.100.55") == []


def test_relevant_evidence_seeds_by_target_username_and_service_context():
    alert = _make_os_alert(details={"username": "alice"})
    evidence = [
        _make_os_event("e-user", username="alice", timestamp="2026-12-17T12:01:00+00:00"),
        _make_os_event("e-svc", username="www-data", process_name="/usr/sbin/nginx", pid=200, timestamp="2026-12-17T12:00:00+00:00"),
        _make_os_event("e-other-ip", source_ip="203.0.113.99", username="alice"),
        _make_os_event("e-unrelated", username="bob", process_name="cron", pid=300),
    ]

    result = _relevant_evidence(evidence, "198.51.100.55", alert=alert)

    assert [e["event_id"] for e in result] == ["e-svc", "e-user"]


def test_relevant_evidence_expands_session_pid_ppid_and_blocks_conflicting_ip_or_host():
    evidence = [
        # Initial seed by source_ip
        _make_os_event(
            "e1-login",
            source_ip="198.51.100.55",
            event_type="accepted_password",
            username="alice",
            session_id="sess-1",
            pid=1001,
            ppid=1,
            timestamp="2026-12-17T12:00:00+00:00",
        ),
        # Same session_id -> included
        _make_os_event(
            "e2-sess",
            username="alice",
            session_id="sess-1",
            pid=1002,
            ppid=1001,
            timestamp="2026-12-17T12:01:00+00:00",
        ),
        # Grandchild via ppid -> pid expansion on second iteration
        _make_os_event(
            "e3-child",
            username="root",
            pid=1003,
            ppid=1002,
            timestamp="2026-12-17T12:02:00+00:00",
        ),
        # Different host -> excluded
        _make_os_event(
            "e4-diff-host",
            host="linux-02",
            username="alice",
            session_id="sess-1",
            timestamp="2026-12-17T12:03:00+00:00",
        ),
        # Conflicting source_ip -> excluded
        _make_os_event(
            "e5-diff-ip",
            source_ip="203.0.113.1",
            username="alice",
            session_id="sess-1",
            timestamp="2026-12-17T12:04:00+00:00",
        ),
    ]

    result = _relevant_evidence(evidence, "198.51.100.55")

    assert [e["event_id"] for e in result] == ["e1-login", "e2-sess", "e3-child"]


def test_relevant_evidence_failed_login_does_not_expand_other_session_by_username():
    evidence = [
        _make_os_event(
            "e1-fail",
            source_ip="198.51.100.55",
            event_type="failed_password",
            username="alice",
            session_id=None,
            pid=500,
            ppid=400,
            timestamp="2026-12-17T12:00:00+00:00",
        ),
        _make_os_event(
            "e2-other-alice",
            username="alice",
            event_type="discovery_command",
            session_id="sess-other",
            pid=600,
            ppid=1,
            timestamp="2026-12-17T12:01:00+00:00",
        ),
    ]

    result = _relevant_evidence(evidence, "198.51.100.55")

    assert [e["event_id"] for e in result] == ["e1-fail"]


def test_relevant_evidence_anchored_user_respects_post_login_window_and_conflicting_session(
    monkeypatch,
):
    monkeypatch.setenv("OS_POST_LOGIN_WINDOW_MINUTES", "5")
    evidence = [
        _make_os_event(
            "e1-login",
            source_ip="198.51.100.55",
            event_type="accepted_password",
            username="alice",
            session_id="sess-1",
            pid=100,
            timestamp="2026-12-17T12:00:00+00:00",
        ),
        # Within 5 min, no session_id -> included via same_anchored_user
        _make_os_event(
            "e2-in-window",
            username="alice",
            session_id=None,
            pid=200,
            timestamp="2026-12-17T12:03:00+00:00",
        ),
        # Outside 5 min window -> excluded
        _make_os_event(
            "e3-out-window",
            username="alice",
            session_id=None,
            pid=201,
            timestamp="2026-12-17T12:10:00+00:00",
        ),
        # Conflicting session_id -> excluded
        _make_os_event(
            "e4-conflict-sess",
            username="alice",
            session_id="sess-999",
            pid=202,
            timestamp="2026-12-17T12:02:00+00:00",
        ),
    ]

    result = _relevant_evidence(evidence, "198.51.100.55")

    assert [e["event_id"] for e in result] == ["e1-login", "e2-in-window"]


# ---------------------------------------------------------------------------
# Test 6: _validate_findings()
# ---------------------------------------------------------------------------


def _make_draft(findings: list[OSFinding], assessment="attempted_attack") -> OSDraft:
    return OSDraft(
        assessment=assessment,
        findings=findings,
        confidence=0.8,
        missing_evidence=[],
        recommended_actions=["Review auth logs."],
    )


def test_validate_findings_empty_findings_with_evidence_raises():
    draft = _make_draft([], assessment="attempted_attack")
    with pytest.raises(ValueError, match="no investigation findings"):
        _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_validate_findings_empty_findings_allowed_when_inconclusive():
    draft = _make_draft([], assessment="inconclusive")
    _validate_findings(draft, [{"event_id": "e1"}], "inconclusive")


def test_validate_findings_blank_text_raises():
    draft = _make_draft([OSFinding(text="   ", event_ids=["e1"])])
    with pytest.raises(ValueError, match="cannot be empty"):
        _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_validate_findings_placeholder_text_raises():
    draft = _make_draft([OSFinding(text="...", event_ids=["e1"])])
    with pytest.raises(ValueError, match="placeholder"):
        _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_validate_findings_missing_event_ids_with_evidence_raises():
    draft = _make_draft([OSFinding(text="Observed failed SSH login.", event_ids=[])])
    with pytest.raises(ValueError, match="real event IDs"):
        _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_validate_findings_unknown_event_id_raises():
    draft = _make_draft([OSFinding(text="Observed failed SSH login.", event_ids=["e-fake"])])
    with pytest.raises(ValueError, match="Unknown evidence IDs"):
        _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_validate_findings_valid_passes():
    draft = _make_draft([
        OSFinding(
            text="Failed SSH login for root from 198.51.100.55 on linux-01.",
            event_ids=["e1"],
        )
    ])
    _validate_findings(draft, [{"event_id": "e1"}], "attempted_attack")


def test_relevant_evidence_service_descendant_non_user_anchor_and_timestamp_edges():
    evidence = [
        # Service process (non-user anchor when username is root, or service pid descendant)
        _make_os_event(
            "e1-svc",
            host=None,
            source_ip="198.51.100.55",
            event_type="process_execution",
            username="root",
            process_name="/usr/sbin/nginx",
            pid=500,
            ppid=1,
            session_id="sess-svc",
            timestamp="2026-12-17T12:00:00+00:00",
        ),
        # Unrelated root event must NOT be pulled in by e1-svc (not a user anchor)
        _make_os_event(
            "e2-unrelated-root",
            username="root",
            process_name="cron",
            pid=999,
            ppid=1,
            timestamp="2026-12-17T12:01:00+00:00",
        ),
        # Two login anchors for alice: later timestamp first, earlier timestamp second
        _make_os_event(
            "e3-login-late",
            source_ip="198.51.100.55",
            event_type="accepted_password",
            username="alice",
            pid=601,
            timestamp="2026-12-17T12:05:00+00:00",
        ),
        _make_os_event(
            "e4-login-early",
            source_ip="198.51.100.55",
            event_type="accepted_password",
            username="alice",
            pid=602,
            timestamp="2026-12-17T12:02:00+00:00",
        ),
        # Anchored user event with missing timestamp -> still included
        _make_os_event(
            "e5-alice-no-ts",
            username="alice",
            pid=603,
            timestamp=None,
        ),
    ]

    result = _relevant_evidence(evidence, "198.51.100.55")
    ids = [e["event_id"] for e in result]

    assert "e1-svc" in ids
    assert "e2-unrelated-root" not in ids
    assert "e5-alice-no-ts" in ids
