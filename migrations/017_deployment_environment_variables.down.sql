DROP TABLE IF EXISTS environment_variables;
DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE code='deployment.secrets.manage');
DELETE FROM permissions WHERE code='deployment.secrets.manage';
