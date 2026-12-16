-- ThreatWeave durable schema.
-- Pure, idempotent SQL only: this file is mounted into
-- /docker-entrypoint-initdb.d/ AND executed by the backend at startup through
-- asyncpg, so it must not contain psql meta-commands such as backslash-g
-- commands, nor database-level statements: the database itself is provisioned
-- by POSTGRES_DB in docker-compose.yml.

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT NOT NULL UNIQUE
        CHECK (length(btrim(username)) BETWEEN 1 AND 64),
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL
        CHECK (length(btrim(full_name)) BETWEEN 1 AND 120),
    role TEXT NOT NULL
        CHECK (role IN ('admin', 'soc_analyst')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip INET NOT NULL,
    target_ip INET NULL,
    target_asset TEXT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    duplicate_count INTEGER NOT NULL DEFAULT 1
        CHECK (duplicate_count >= 1),
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_event_timestamp
    ON alerts (event_timestamp DESC, alert_id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_alert_type ON alerts (alert_type);

CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL UNIQUE
        REFERENCES alerts (alert_id) ON DELETE CASCADE,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    linked_alert_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    error TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_investigations_created_at
    ON investigations (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_investigations_status
    ON investigations (status);

CREATE TABLE IF NOT EXISTS reports (
    report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id TEXT NOT NULL UNIQUE
        REFERENCES investigations (investigation_id) ON DELETE CASCADE,
    status TEXT NOT NULL
        CHECK (status IN ('completed', 'partial', 'failed')),
    results JSONB NOT NULL DEFAULT '{}'::jsonb,
    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    confidence DOUBLE PRECISION NULL
        CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    outcomes JSONB NOT NULL DEFAULT '[]'::jsonb,
    llm_events JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS action_executions (
    execution_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    approval_status TEXT NOT NULL
        CHECK (approval_status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED', 'FAILED', 'CANCELLED')),
    approved_by TEXT NULL,
    decision_reason TEXT NULL,
    mode TEXT NOT NULL DEFAULT 'dry_run'
        CHECK (mode IN ('dry_run', 'docker', 'ssh', 'local')),
    tool_calls JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL DEFAULT '',
    error TEXT NULL,
    rollback JSONB NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (incident_id, action_id)
);

CREATE INDEX IF NOT EXISTS idx_action_executions_incident_id
    ON action_executions (incident_id);
CREATE INDEX IF NOT EXISTS idx_action_executions_status
    ON action_executions (approval_status);
-- ---------------------------------------------------------------------------
-- Correlator persistence (additive, idempotent).
-- Relational entities keep searchable links/approvals queryable; nested
-- evidence, entities, timelines, and report payloads live in JSONB columns
-- mirroring the existing Correlator Pydantic contracts exactly.
-- ---------------------------------------------------------------------------

CREATE SEQUENCE IF NOT EXISTS correlation_incident_seq START WITH 1;

CREATE TABLE IF NOT EXISTS correlation_findings (
    finding_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    result_id TEXT NULL,
    agent_id TEXT NOT NULL,
    agent_key TEXT NULL,
    orchestrator_status TEXT NOT NULL,
    result_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    alert_type TEXT NULL,
    rule_id TEXT NULL,
    rule_type TEXT NULL,
    severity TEXT NULL,
    event_time TIMESTAMPTZ NULL,
    event_time_source TEXT NOT NULL DEFAULT 'missing'
        CHECK (event_time_source IN ('alert', 'evidence', 'details', 'missing')),
    ingestion_time TIMESTAMPTZ NOT NULL,
    clock_skew_note TEXT NULL,
    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    entities JSONB NOT NULL DEFAULT '{}'::jsonb,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0
        CHECK (confidence >= 0 AND confidence <= 1),
    agent_recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key TEXT NOT NULL DEFAULT '',
    -- Plain column (no FK): findings are saved before their incident exists,
    -- and incident membership is enforced relationally by incident_findings.
    incident_id TEXT NULL,
    correlation_status TEXT NOT NULL DEFAULT 'UNASSIGNED'
        CHECK (correlation_status IN ('ASSIGNED', 'UNASSIGNED', 'UNCERTAIN'))
);

CREATE INDEX IF NOT EXISTS idx_corr_findings_event_time
    ON correlation_findings (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_corr_findings_ingestion_time
    ON correlation_findings (ingestion_time DESC);
CREATE INDEX IF NOT EXISTS idx_corr_findings_alert_id
    ON correlation_findings (alert_id);
CREATE INDEX IF NOT EXISTS idx_corr_findings_incident_id
    ON correlation_findings (incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'MEDIUM'
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'INFO')),
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5
        CHECK (confidence >= 0 AND confidence <= 1),
    confidence_rationale TEXT NOT NULL DEFAULT '',
    alert_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    agent_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_observed_time TIMESTAMPTZ NULL,
    last_observed_time TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    summary TEXT NOT NULL,
    confirmed_facts JSONB NOT NULL DEFAULT '[]'::jsonb,
    hypotheses JSONB NOT NULL DEFAULT '[]'::jsonb,
    cross_agent_analysis TEXT NOT NULL DEFAULT '',
    impact_assessment TEXT NOT NULL DEFAULT '',
    unconfirmed_impact JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_information JSONB NOT NULL DEFAULT '[]'::jsonb,
    rejected_candidates JSONB NOT NULL DEFAULT '[]'::jsonb,
    historical_context_used TEXT NOT NULL DEFAULT '',
    attack_chain JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline JSONB NOT NULL DEFAULT '[]'::jsonb,
    relationship_assessments JSONB NOT NULL DEFAULT '[]'::jsonb,
    uncertain_relationships JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    report JSONB NOT NULL DEFAULT '{}'::jsonb,
    audit_history JSONB NOT NULL DEFAULT '[]'::jsonb,
    merged_into_incident_id TEXT NULL
        REFERENCES incidents (incident_id) ON DELETE SET NULL,
    merged_source_incident_ids JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_incidents_last_observed
    ON incidents (last_observed_time DESC);

CREATE TABLE IF NOT EXISTS incident_findings (
    incident_id TEXT NOT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL
        REFERENCES correlation_findings (finding_id) ON DELETE CASCADE,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, finding_id)
);

CREATE INDEX IF NOT EXISTS idx_incident_findings_finding
    ON incident_findings (finding_id);

CREATE TABLE IF NOT EXISTS finding_relationships (
    relationship_id TEXT PRIMARY KEY,
    source_finding_id TEXT NOT NULL
        REFERENCES correlation_findings (finding_id) ON DELETE CASCADE,
    target_finding_id TEXT NULL
        REFERENCES correlation_findings (finding_id) ON DELETE CASCADE,
    target_incident_id TEXT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    status TEXT NOT NULL
        CHECK (status IN ('CONFIRMED', 'LIKELY', 'POSSIBLE', 'UNRELATED', 'INSUFFICIENT_INFO')),
    relationship_type TEXT NOT NULL
        CHECK (relationship_type IN ('DIRECT', 'INDIRECT', 'CONTEXTUAL_ONLY', 'NONE')),
    reasoning TEXT NOT NULL,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradicting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    shared_entities_contextual JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_information JSONB NOT NULL DEFAULT '[]'::jsonb,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5
        CHECK (confidence >= 0 AND confidence <= 1),
    assessed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_finding_relationships_source
    ON finding_relationships (source_finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_relationships_target_incident
    ON finding_relationships (target_incident_id);

CREATE TABLE IF NOT EXISTS uncertain_relationships (
    uncertainty_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL
        REFERENCES correlation_findings (finding_id) ON DELETE CASCADE,
    candidate_incident_id TEXT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    candidate_finding_id TEXT NULL
        REFERENCES correlation_findings (finding_id) ON DELETE CASCADE,
    reason_for_uncertainty TEXT NOT NULL,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradicting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    needed_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    recorded_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_uncertain_finding
    ON uncertain_relationships (finding_id);

CREATE TABLE IF NOT EXISTS incident_recommendations (
    action_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    action_type TEXT NOT NULL
        CHECK (action_type IN (
            'REVIEW_AUTH_HISTORY', 'VERIFY_AUTHORIZED_ACTIVITY', 'MONITOR_ACCOUNT',
            'MONITOR_HOST', 'MONITOR_NETWORK_ACTIVITY', 'COLLECT_ADDITIONAL_TELEMETRY',
            'INVESTIGATE_RELATED_EVENTS', 'TEMPORARY_IP_BLOCK', 'CONTAINMENT_REVIEW',
            'DOCUMENT_AND_CLOSE'
        )),
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    expected_benefit TEXT NOT NULL DEFAULT '',
    risks JSONB NOT NULL DEFAULT '[]'::jsonb,
    prerequisites JSONB NOT NULL DEFAULT '[]'::jsonb,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5
        CHECK (confidence >= 0 AND confidence <= 1),
    approval_status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL'
        CHECK (approval_status IN (
            'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED', 'FAILED', 'CANCELLED'
        )),
    approved_by TEXT NULL,
    decision_reason TEXT NULL,
    decided_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_recommendations_incident
    ON incident_recommendations (incident_id);
CREATE INDEX IF NOT EXISTS idx_recommendations_status
    ON incident_recommendations (approval_status);

CREATE TABLE IF NOT EXISTS merge_recommendations (
    merge_id TEXT PRIMARY KEY,
    canonical_incident_id TEXT NOT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'PENDING_REVIEW'
        CHECK (status IN ('PENDING_REVIEW', 'APPROVED', 'REJECTED', 'EXECUTED')),
    reasoning TEXT NOT NULL,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradicting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    decided_by TEXT NULL,
    decided_at TIMESTAMPTZ NULL,
    decision_reason TEXT NULL,
    executed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_merge_canonical
    ON merge_recommendations (canonical_incident_id);

CREATE TABLE IF NOT EXISTS merge_recommendation_sources (
    merge_id TEXT NOT NULL
        REFERENCES merge_recommendations (merge_id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    PRIMARY KEY (merge_id, incident_id)
);

CREATE TABLE IF NOT EXISTS incident_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id TEXT NOT NULL
        REFERENCES incidents (incident_id) ON DELETE CASCADE,
    action TEXT NOT NULL
        CHECK (action IN (
            'CREATED', 'UPDATED', 'MERGE_RECOMMENDED', 'MERGE_APPROVED',
            'MERGE_REJECTED', 'MERGED', 'REPORT_GENERATED', 'REPORT_FAILED',
            'APPROVAL_UPDATED'
        )),
    reason TEXT NOT NULL,
    alert_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    entry_timestamp TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_audit_incident
    ON incident_audit (incident_id, entry_timestamp);

CREATE TABLE IF NOT EXISTS correlation_runs (
    idempotency_key TEXT PRIMARY KEY,
    correlation_run_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    status TEXT NOT NULL,
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_correlation_runs_alert
    ON correlation_runs (alert_id);
