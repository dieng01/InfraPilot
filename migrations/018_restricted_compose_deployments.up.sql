ALTER TABLE deployments
    ADD COLUMN deployment_type VARCHAR(16) NOT NULL DEFAULT 'image'
        CHECK (deployment_type IN ('image','compose')),
    ADD COLUMN compose_spec JSONB,
    ADD CONSTRAINT deployments_compose_spec_check CHECK (
        (deployment_type='image' AND compose_spec IS NULL)
        OR (deployment_type='compose' AND compose_spec IS NOT NULL)
    );
