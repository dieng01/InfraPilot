ALTER TABLE jobs
    ALTER COLUMN organization_id DROP NOT NULL;

CREATE UNIQUE INDEX idx_jobs_platform_idempotency
    ON jobs(idempotency_key)
    WHERE organization_id IS NULL AND idempotency_key IS NOT NULL;

CREATE TABLE backup_runs (
    id UUID PRIMARY KEY,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','succeeded','failed','expired')),
    source VARCHAR(80) NOT NULL DEFAULT 'control_plane_postgres',
    bucket VARCHAR(255) NOT NULL,
    object_key VARCHAR(1024) NOT NULL,
    size_bytes BIGINT,
    checksum_sha256 CHAR(64),
    error_message VARCHAR(4096),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    verified_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    expired_at TIMESTAMPTZ,
    job_id UUID UNIQUE REFERENCES jobs(id) ON DELETE SET NULL
);

CREATE INDEX idx_backup_runs_retention
    ON backup_runs(status,expires_at)
    WHERE status IN ('succeeded','failed');

CREATE TABLE workflows (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    definition JSONB NOT NULL CHECK (jsonb_typeof(definition)='object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id,name)
);

CREATE TABLE workflow_runs (
    id UUID PRIMARY KEY,
    workflow_id UUID NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
    requested_by UUID REFERENCES users(id) ON DELETE SET NULL,
    error_message VARCHAR(4096),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    job_id UUID UNIQUE REFERENCES jobs(id) ON DELETE SET NULL
);

CREATE INDEX idx_workflow_runs_org_time
    ON workflow_runs(organization_id,created_at DESC);

CREATE TABLE workflow_step_runs (
    id UUID PRIMARY KEY,
    workflow_run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    step_key VARCHAR(100) NOT NULL,
    step_type VARCHAR(50) NOT NULL,
    step_order INTEGER NOT NULL,
    status VARCHAR(20) NOT NULL
        CHECK (status IN ('pending','running','succeeded','failed','skipped')),
    input JSONB NOT NULL DEFAULT '{}'::jsonb,
    output JSONB,
    error_message VARCHAR(4096),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    UNIQUE (workflow_run_id,step_key),
    UNIQUE (workflow_run_id,step_order)
);

CREATE INDEX idx_workflow_step_runs_pending
    ON workflow_step_runs(workflow_run_id,step_order,status);
