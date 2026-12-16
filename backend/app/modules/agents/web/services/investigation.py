import hashlib
import json
from typing import Any
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema
from app.modules.agents.web.services.evidence import build_evidence
from app.modules.agents.web.services.confidence import validate_confidence


def _evidence_identity(item: Any) -> str:
    """Stable identity for one evidence item (never invented evidence)."""
    if isinstance(item, dict):
        for key in ("event_id", "event_reference", "doc_id", "_id"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        request = item.get("request") if isinstance(item.get("request"), dict) else {}
        return "|".join(
            str(part or "")
            for part in (
                item.get("timestamp"),
                request.get("method"),
                request.get("url"),
                item.get("source_ip"),
            )
        )
    return str(item)[:120]


_FOLLOWUP_PROVENANCE_KEYS = (
    "parent_alert_id",
    "followup_round",
    "followup_from_result_id",
    "source_result_id",
)

# Detail keys whose list values are semantically unordered collections (sets
# of observations/limitations/assessments). Ordered sequences such as
# ``attack_chain`` are deliberately excluded and keep their original order.
_UNORDERED_DETAIL_LIST_KEYS = frozenset(
    {
        "limitations",
        "missing_evidence",
        "unassessed_event_references",
        "recommended_actions",
        "findings",
        "evidence",
        "assessments",
    }
)


def _canonicalize_detail_value(value: Any, *, key: str | None = None) -> Any:
    """Canonicalize a details payload for deterministic result-ID hashing.

    Mapping keys are sorted and known semantically unordered list values are
    canonicalized by their JSON representation so an identical retry that
    returns the same items in a different order still hashes to the same ID.
    """
    if isinstance(value, dict):
        return {
            k: _canonicalize_detail_value(v, key=k)
            for k, v in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, list):
        items = [_canonicalize_detail_value(item, key=key) for item in value]
        if key in _UNORDERED_DETAIL_LIST_KEYS:
            items.sort(key=lambda item: json.dumps(item, sort_keys=True, default=str))
        return items
    return value


def _stable_result_id(
    alert: AlertSchema,
    evidence: list[Any],
    *,
    findings: list[str] | None = None,
    status: str | None = None,
    confidence: float | None = None,
    recommended_actions: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    """Deterministic result ID for one Web investigation interpretation.

    Seeded from the alert fingerprint, the identities of the evidence actually
    investigated, and the interpretation identity (findings, status,
    confidence, recommendations and details). Two distinct interpretations of
    the same alert/evidence therefore get distinct IDs instead of collapsing
    into one in the Orchestrator result reducer, while an identical retry
    (same alert, evidence and interpretation) still yields the same ID for
    idempotent deduplication. Never seeded from randomness.
    """
    source_ip = (
        str(alert.source.ip)
        if getattr(alert, "source", None) is not None and alert.source.ip is not None
        else ""
    )
    target = getattr(alert, "target", None)
    target_ip = (
        str(target.ip) if target is not None and getattr(target, "ip", None) is not None else ""
    )
    target_asset = (
        target.asset.strip()
        if target is not None and isinstance(getattr(target, "asset", None), str)
        else ""
    )
    timestamp = alert.timestamp.isoformat() if hasattr(alert.timestamp, "isoformat") else str(alert.timestamp)
    seed_payload: dict[str, Any] = {
        "alert_id": alert.alert_id,
        "alert_type": alert.alert_type,
        "rule_id": getattr(alert, "rule_id", None),
        "source_ip": source_ip,
        "target_ip": target_ip,
        "target_asset": target_asset,
        "timestamp": timestamp,
        "evidence": sorted(_evidence_identity(item) for item in evidence),
        "findings": sorted(str(item) for item in (findings or [])),
        "status": status,
        "confidence": confidence,
        "recommended_actions": sorted(
            str(item) for item in (recommended_actions or [])
        ),
        "details": _canonicalize_detail_value(details or {}),
    }
    seed = json.dumps(
        seed_payload,
        sort_keys=True,
        default=str,
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"web-result-{digest}"


def build_investigation_result(
    alert: AlertSchema,
    findings: list[str],
    events: list[dict],
    confidence: float,
    recommended_actions: list[str] | None = None,
    details: dict[str, Any] | None = None,
    status: str = "COMPLETED",
    evidence: list[Any] | None = None,
) -> InvestigationResultSchema:
    """Build the final investigation result for the Web Agent."""

    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    validated_confidence = validate_confidence(confidence)

    final_evidence = (
        evidence if evidence is not None
        else build_evidence(events)
    )
    final_details = dict(details or {})
    # Preserve follow-up lineage carried on a derived alert so orchestrator
    # outcomes -> Correlator findings/evidence remain traceable to the result
    # that triggered the follow-up. Only explicit provenance keys are copied.
    alert_details = getattr(alert, "details", None)
    if isinstance(alert_details, dict):
        for key in _FOLLOWUP_PROVENANCE_KEYS:
            value = alert_details.get(key)
            if value is not None and key not in final_details:
                final_details[key] = value
    final_actions = list(recommended_actions or [])
    validated_confidence = float(validated_confidence)

    return InvestigationResultSchema(
        result_id=_stable_result_id(
            alert,
            final_evidence,
            findings=findings,
            status=status,
            confidence=validated_confidence,
            recommended_actions=final_actions,
            details=final_details,
        ),
        alert_id=alert.alert_id,
        agent_id="WEB",
        status=status,
        findings=findings,
        evidence=final_evidence,
        confidence=validated_confidence,
        recommended_actions=final_actions,
        details=final_details,
    )
