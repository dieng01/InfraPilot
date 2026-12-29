DROP TABLE deployment_logs;
DROP INDEX idx_deployments_app_idempotency;

ALTER TABLE deployments
    DROP COLUMN idempotency_key,
    DROP COLUMN error_message,
    DROP COLUMN container_id,
    DROP COLUMN rollback_container_id,
    DROP COLUMN agent_job_id,
    DROP COLUMN dispatch_job_id,
    DROP COLUMN host_port,
    DROP COLUMN container_port,
    DROP COLUMN image_ref;
