DELETE FROM role_permissions
WHERE permission_id IN (
    SELECT id FROM permissions WHERE code IN ('server.service.enable', 'server.service.disable')
);

DELETE FROM permissions WHERE code IN ('server.service.enable', 'server.service.disable');
