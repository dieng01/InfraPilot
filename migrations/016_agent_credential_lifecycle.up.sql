ALTER TABLE server_credentials
    ADD COLUMN credential_generation BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN revoked_at TIMESTAMPTZ,
    ADD COLUMN revocation_reason VARCHAR(250);

ALTER TABLE server_credentials
    ADD CONSTRAINT chk_server_credentials_generation CHECK (credential_generation > 0),
    ADD CONSTRAINT chk_server_credentials_status CHECK (
        (status = 'active' AND revoked_at IS NULL) OR
        (status = 'revoked' AND revoked_at IS NOT NULL)
    );

CREATE UNIQUE INDEX idx_server_credentials_generation
    ON server_credentials(server_id, credential_generation);

ALTER TABLE server_agent_tokens
    ADD COLUMN purpose VARCHAR(20) NOT NULL DEFAULT 'register',
    ADD CONSTRAINT chk_server_agent_tokens_purpose CHECK (
        purpose IN ('register', 'reenroll') AND
        (purpose <> 'reenroll' OR server_id IS NOT NULL)
    );

CREATE INDEX idx_server_agent_tokens_server
    ON server_agent_tokens(server_id, purpose, expires_at)
    WHERE used_at IS NULL;
