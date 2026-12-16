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
