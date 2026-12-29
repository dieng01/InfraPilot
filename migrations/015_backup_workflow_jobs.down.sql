DROP TABLE IF EXISTS workflow_step_runs;
DROP TABLE IF EXISTS workflow_runs;
DROP TABLE IF EXISTS workflows;
DROP TABLE IF EXISTS backup_runs;

DELETE FROM outbox
WHERE aggregate_id IN (SELECT id FROM jobs WHERE organization_id IS NULL);
DELETE FROM jobs WHERE organization_id IS NULL;

DROP INDEX IF EXISTS idx_jobs_platform_idempotency;
ALTER TABLE jobs
    ALTER COLUMN organization_id SET NOT NULL;
