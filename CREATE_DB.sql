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

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'MEDIUM'
        CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'info', 'low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'UNCERTAIN', 'CLOSED', 'MERGED')),
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5
        CHECK (confidence >= 0 AND confidence <= 1),
    confidence_rationale TEXT NOT NULL DEFAULT '',
    alert_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    investigation_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    finding_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    agent_sources TEXT[] NOT NULL DEFAULT '{}'::text[],
    confirmed_facts JSONB NOT NULL DEFAULT '[]'::jsonb,
    hypotheses JSONB NOT NULL DEFAULT '[]'::jsonb,
    cross_agent_analysis TEXT NOT NULL DEFAULT '',
    impact_assessment TEXT NOT NULL DEFAULT '',
    unconfirmed_impact JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_information JSONB NOT NULL DEFAULT '[]'::jsonb,
    attack_chain JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    audit_history JSONB NOT NULL DEFAULT '[]'::jsonb,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_observed_time TIMESTAMPTZ NULL,
    last_observed_time TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_incidents_updated_at
    ON incidents (updated_at DESC, incident_id DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity
    ON incidents (severity);
