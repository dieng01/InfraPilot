INSERT INTO permissions (code, description) VALUES
    ('monitor.read', 'View monitors and check history'),
    ('monitor.manage', 'Create and manage monitors'),
    ('logs.read', 'Search centralized logs'),
    ('incident.read', 'View incidents'),
    ('incident.manage', 'Manage incidents and maintenance windows'),
    ('notification.manage', 'Manage notification channels'),
    ('status-page.manage', 'Manage public status pages')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.name = 'Owner' AND r.is_system = TRUE
  AND p.code IN (
      'monitor.read', 'monitor.manage', 'logs.read', 'incident.read',
      'incident.manage', 'notification.manage', 'status-page.manage'
  )
ON CONFLICT DO NOTHING;

CREATE TABLE monitors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    type VARCHAR(8) NOT NULL CHECK (type IN ('http', 'tcp', 'dns')),
    target VARCHAR(2048) NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 60 CHECK (interval_seconds BETWEEN 60 AND 3600),
    timeout_seconds INTEGER NOT NULL DEFAULT 10 CHECK (timeout_seconds BETWEEN 1 AND 30),
    expected_status INTEGER CHECK (expected_status BETWEEN 100 AND 599),
    expected_value VARCHAR(255),
    retries INTEGER NOT NULL DEFAULT 1 CHECK (retries BETWEEN 0 AND 5),
    failure_threshold INTEGER NOT NULL DEFAULT 2 CHECK (failure_threshold BETWEEN 1 AND 5),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    current_status VARCHAR(8) NOT NULL DEFAULT 'unknown' CHECK (current_status IN ('unknown', 'up', 'down')),
    last_checked_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (id, organization_id)
);
CREATE INDEX idx_monitors_due ON monitors(next_run_at) WHERE enabled = TRUE;
CREATE INDEX idx_monitors_org ON monitors(organization_id, created_at DESC);

CREATE TABLE monitor_checks (
    id BIGSERIAL PRIMARY KEY,
    monitor_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    status VARCHAR(8) NOT NULL CHECK (status IN ('up', 'down')),
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    response_status INTEGER CHECK (response_status BETWEEN 100 AND 599),
    error_message VARCHAR(512),
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (monitor_id, organization_id) REFERENCES monitors(id, organization_id) ON DELETE CASCADE
);
CREATE INDEX idx_monitor_checks_history ON monitor_checks(monitor_id, checked_at DESC);
CREATE INDEX idx_monitor_checks_retention ON monitor_checks(checked_at);

CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    monitor_id UUID,
    title VARCHAR(200) NOT NULL,
    summary VARCHAR(2000) NOT NULL DEFAULT '',
    severity VARCHAR(12) NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    status VARCHAR(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    assigned_to UUID REFERENCES users(id) ON DELETE SET NULL,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acknowledged_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (monitor_id, organization_id) REFERENCES monitors(id, organization_id)
);
CREATE UNIQUE INDEX idx_incidents_active_monitor
    ON incidents(monitor_id) WHERE monitor_id IS NOT NULL AND status IN ('open', 'acknowledged');
CREATE INDEX idx_incidents_org_status ON incidents(organization_id, status, opened_at DESC);

CREATE TABLE incident_events (
    id BIGSERIAL PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type VARCHAR(24) NOT NULL CHECK (event_type IN ('opened', 'acknowledged', 'resolved', 'assigned', 'note', 'system')),
    note VARCHAR(2000) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_incident_events_timeline ON incident_events(incident_id, created_at);

CREATE TABLE maintenance_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (ends_at > starts_at),
    UNIQUE (id, organization_id)
);
CREATE INDEX idx_maintenance_windows_active ON maintenance_windows(organization_id, starts_at, ends_at);

CREATE TABLE maintenance_window_monitors (
    window_id UUID NOT NULL,
    monitor_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    PRIMARY KEY (window_id, monitor_id),
    FOREIGN KEY (window_id, organization_id) REFERENCES maintenance_windows(id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (monitor_id, organization_id) REFERENCES monitors(id, organization_id) ON DELETE CASCADE
);

CREATE TABLE notification_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    type VARCHAR(12) NOT NULL CHECK (type IN ('webhook', 'slack', 'teams')),
    encrypted_url TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (id, organization_id)
);

CREATE TABLE notification_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    channel_id UUID NOT NULL,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type VARCHAR(16) NOT NULL CHECK (event_type IN ('opened', 'acknowledged', 'resolved')),
    payload JSONB NOT NULL,
    status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error VARCHAR(512),
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (channel_id, organization_id) REFERENCES notification_channels(id, organization_id) ON DELETE CASCADE
);
CREATE INDEX idx_notification_deliveries_due
    ON notification_deliveries(next_attempt_at) WHERE status = 'pending';

CREATE TABLE status_pages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    slug VARCHAR(80) NOT NULL UNIQUE,
    description VARCHAR(1000) NOT NULL DEFAULT '',
    published BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (id, organization_id)
);

CREATE TABLE status_page_monitors (
    page_id UUID NOT NULL,
    monitor_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    PRIMARY KEY (page_id, monitor_id),
    FOREIGN KEY (page_id, organization_id) REFERENCES status_pages(id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (monitor_id, organization_id) REFERENCES monitors(id, organization_id) ON DELETE CASCADE
);
