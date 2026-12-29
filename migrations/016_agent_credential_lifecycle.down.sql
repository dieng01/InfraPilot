DROP INDEX IF EXISTS idx_server_agent_tokens_server;

ALTER TABLE server_agent_tokens
    DROP CONSTRAINT IF EXISTS chk_server_agent_tokens_purpose,
    DROP COLUMN IF EXISTS purpose;

DROP INDEX IF EXISTS idx_server_credentials_generation;

ALTER TABLE server_credentials
    DROP CONSTRAINT IF EXISTS chk_server_credentials_generation,
    DROP CONSTRAINT IF EXISTS chk_server_credentials_status,
    DROP COLUMN IF EXISTS credential_generation,
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS revocation_reason;
