CREATE TABLE server_firewall_inventory (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    snapshot JSONB NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL
);
