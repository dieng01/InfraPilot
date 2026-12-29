ALTER TABLE deployments
    DROP CONSTRAINT IF EXISTS deployments_compose_spec_check,
    DROP COLUMN IF EXISTS compose_spec,
    DROP COLUMN IF EXISTS deployment_type;
