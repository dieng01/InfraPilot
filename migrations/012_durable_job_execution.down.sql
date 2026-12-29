DROP INDEX idx_jobs_execution_claim;
DROP INDEX idx_jobs_org_idempotency;
CREATE UNIQUE INDEX idx_jobs_idempotency
    ON jobs(idempotency_key)
    WHERE idempotency_key IS NOT NULL;

ALTER TABLE jobs
    DROP COLUMN lease_token,
    DROP COLUMN available_at,
    DROP COLUMN execution_target;
