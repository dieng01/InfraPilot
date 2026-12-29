DROP INDEX IF EXISTS idx_agent_jobs_lease;

ALTER TABLE jobs
    DROP COLUMN IF EXISTS retry_safe;
