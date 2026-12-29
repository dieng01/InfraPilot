ALTER TABLE deployments
    ADD COLUMN image_ref VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN container_port INTEGER NOT NULL DEFAULT 80
        CHECK (container_port BETWEEN 1 AND 65535),
    ADD COLUMN host_port INTEGER
        CHECK (host_port IS NULL OR host_port BETWEEN 1 AND 65535),
    ADD COLUMN rollback_container_id VARCHAR(128),
    ADD COLUMN dispatch_job_id UUID REFERENCES jobs(id) ON DELETE SET NULL,
    ADD COLUMN agent_job_id UUID REFERENCES jobs(id) ON DELETE SET NULL,
    ADD COLUMN container_id VARCHAR(128),
    ADD COLUMN error_message TEXT,
    ADD COLUMN idempotency_key VARCHAR(128);

CREATE UNIQUE INDEX idx_deployments_app_idempotency
    ON deployments(application_id,idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE deployment_logs (
    id BIGSERIAL PRIMARY KEY,
    deployment_id UUID NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    level VARCHAR(20) NOT NULL,
    message VARCHAR(4096) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_deployment_logs_time
    ON deployment_logs(deployment_id,created_at);
