ALTER TABLE jobs
    ADD COLUMN retry_safe BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX idx_agent_jobs_lease
    ON jobs(server_id, lease_until)
    WHERE status IN ('leased', 'running');
