ALTER TABLE applications
    ADD CONSTRAINT applications_id_organization_id_artifacts_key UNIQUE (id, organization_id);

CREATE TABLE application_artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL,
    original_filename VARCHAR(255) NOT NULL,
    object_key TEXT NOT NULL UNIQUE,
    content_type VARCHAR(100) NOT NULL DEFAULT 'application/zip'
        CHECK (content_type = 'application/zip'),
    size_bytes BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 52428800),
    expanded_size_bytes BIGINT NOT NULL CHECK (expanded_size_bytes BETWEEN 0 AND 262144000),
    file_count INTEGER NOT NULL CHECK (file_count BETWEEN 1 AND 10000),
    checksum_sha256 CHAR(64) NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
    idempotency_key VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT application_artifacts_application_org_fkey
        FOREIGN KEY (application_id, organization_id)
        REFERENCES applications(id, organization_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX idx_application_artifacts_idempotency
    ON application_artifacts(application_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_application_artifacts_recent
    ON application_artifacts(application_id, created_at DESC);
