ALTER TABLE server_agent_tokens
    ADD COLUMN server_id UUID REFERENCES servers(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX idx_server_credentials_serial
    ON server_credentials(certificate_serial)
    WHERE certificate_serial IS NOT NULL;

CREATE INDEX idx_agent_jobs_poll
    ON jobs(server_id, created_at)
    WHERE status IN ('pending', 'queued');
