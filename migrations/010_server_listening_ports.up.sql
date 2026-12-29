CREATE TABLE server_port_inventory (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE server_listening_ports (
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    protocol VARCHAR(3) NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    address VARCHAR(64) NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    pid INTEGER NOT NULL DEFAULT 0 CHECK (pid >= 0),
    PRIMARY KEY (server_id, protocol, address, port, pid)
);
