CREATE TABLE server_containers (
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    container_id VARCHAR(128) NOT NULL,
    names JSONB NOT NULL DEFAULT '[]'::jsonb,
    image TEXT NOT NULL DEFAULT '',
    state VARCHAR(50) NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, container_id)
);
