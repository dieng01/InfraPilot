DROP INDEX IF EXISTS idx_agent_jobs_poll;
DROP INDEX IF EXISTS idx_server_credentials_serial;

ALTER TABLE server_agent_tokens
    DROP COLUMN IF EXISTS server_id;
