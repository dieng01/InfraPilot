ALTER TABLE environments
    ADD CONSTRAINT environments_id_application_id_key UNIQUE (id, application_id);

CREATE TABLE github_installations (
    installation_id BIGINT PRIMARY KEY CHECK (installation_id > 0),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    account_login VARCHAR(255) NOT NULL,
    account_type VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    connected_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (installation_id, organization_id)
);

CREATE TABLE application_github_repositories (
    application_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id BIGINT NOT NULL,
    repository_id BIGINT NOT NULL CHECK (repository_id > 0),
    full_name VARCHAR(255) NOT NULL,
    branch VARCHAR(255) NOT NULL,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    connected_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT application_github_repository_app_org_fkey
        FOREIGN KEY (application_id, organization_id)
        REFERENCES applications(id, organization_id) ON DELETE CASCADE,
    CONSTRAINT application_github_repository_environment_app_fkey
        FOREIGN KEY (environment_id, application_id)
        REFERENCES environments(id, application_id) ON DELETE CASCADE,
    CONSTRAINT application_github_repository_installation_org_fkey
        FOREIGN KEY (installation_id, organization_id)
        REFERENCES github_installations(installation_id, organization_id) ON DELETE CASCADE,
    UNIQUE (installation_id, repository_id, application_id)
);

CREATE INDEX idx_application_github_repositories_repo
    ON application_github_repositories(installation_id, repository_id);

CREATE TABLE github_webhook_events (
    delivery_id UUID PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    action VARCHAR(64),
    installation_id BIGINT,
    repository_id BIGINT,
    payload_sha256 CHAR(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    outcome VARCHAR(32) NOT NULL CHECK (outcome IN ('received', 'ignored', 'blocked_sandbox')),
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE github_push_triggers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    delivery_id UUID NOT NULL UNIQUE REFERENCES github_webhook_events(delivery_id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    repository_id BIGINT NOT NULL CHECK (repository_id > 0),
    ref VARCHAR(255) NOT NULL,
    commit_sha VARCHAR(64) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40,64}$'),
    outcome VARCHAR(32) NOT NULL DEFAULT 'blocked_sandbox'
        CHECK (outcome IN ('blocked_sandbox')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (application_id, repository_id, ref, commit_sha)
);

CREATE TABLE github_installation_states (
    state_hash CHAR(64) PRIMARY KEY CHECK (state_hash ~ '^[0-9a-f]{64}$'),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
