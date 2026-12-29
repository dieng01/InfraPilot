INSERT INTO permissions (code, description) VALUES
('server.service.enable', 'Enable services'),
('server.service.disable', 'Disable services')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.name = 'Owner' AND r.is_system = TRUE
  AND p.code IN ('server.service.enable', 'server.service.disable')
ON CONFLICT DO NOTHING;
