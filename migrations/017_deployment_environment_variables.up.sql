CREATE TABLE environment_variables (
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL CHECK (name ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'),
    encrypted_value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (environment_id, name)
);

INSERT INTO permissions (code, description)
VALUES ('deployment.secrets.manage', 'Manage encrypted deployment environment variables')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions(role_id,permission_id)
SELECT r.id,p.id
FROM roles r CROSS JOIN permissions p
WHERE r.is_system AND LOWER(r.name) IN ('owner','admin')
  AND p.code='deployment.secrets.manage'
ON CONFLICT DO NOTHING;
