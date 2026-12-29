DROP TABLE IF EXISTS status_page_monitors;
DROP TABLE IF EXISTS status_pages;
DROP TABLE IF EXISTS notification_deliveries;
DROP TABLE IF EXISTS notification_channels;
DROP TABLE IF EXISTS maintenance_window_monitors;
DROP TABLE IF EXISTS maintenance_windows;
DROP TABLE IF EXISTS incident_events;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS monitor_checks;
DROP TABLE IF EXISTS monitors;
DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE code IN (
    'monitor.read', 'monitor.manage', 'logs.read', 'incident.read',
    'incident.manage', 'notification.manage', 'status-page.manage'
));
DELETE FROM permissions WHERE code IN (
    'monitor.read', 'monitor.manage', 'logs.read', 'incident.read',
    'incident.manage', 'notification.manage', 'status-page.manage'
);
