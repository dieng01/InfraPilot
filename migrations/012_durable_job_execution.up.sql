ALTER TABLE jobs
    ADD COLUMN execution_target VARCHAR(16) NOT NULL DEFAULT 'worker'
        CHECK (execution_target IN ('worker', 'agent')),
    ADD COLUMN available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN lease_token UUID;

UPDATE jobs
SET execution_target='agent'
WHERE type IN (
    'server.inventory',
    'system.process.list',
    'system.port.list',
    'system.firewall.list',
    'docker.image.deploy',
    'system.service.list',
    'system.service.status',
    'docker.image.list'
) OR type LIKE 'system.service.%'
  OR type LIKE 'system.process.%'
  OR type LIKE 'system.port.%'
  OR type LIKE 'system.firewall.%'
  OR type LIKE 'docker.container.%';

DROP INDEX idx_jobs_idempotency;
CREATE UNIQUE INDEX idx_jobs_org_idempotency
    ON jobs(organization_id,idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_jobs_execution_claim
    ON jobs(execution_target,status,available_at,created_at);
