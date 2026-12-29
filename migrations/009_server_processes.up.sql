CREATE TABLE server_process_inventory (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE server_processes (
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    pid INTEGER NOT NULL,
    name VARCHAR(255) NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT '',
    PRIMARY KEY (server_id, pid)
);
