ALTER TABLE target_routes ADD COLUMN unit TEXT NOT NULL DEFAULT '';

CREATE TABLE target_port_pools (
    target_id   TEXT PRIMARY KEY REFERENCES targets(id),
    min_port    INTEGER NOT NULL,
    max_port    INTEGER NOT NULL,
    observed_at TEXT NOT NULL
);

CREATE TABLE target_port_allocations (
    target_id  TEXT NOT NULL REFERENCES targets(id),
    port       INTEGER NOT NULL,
    deployment TEXT NOT NULL,
    unit       TEXT NOT NULL,
    service    TEXT NOT NULL,
    endpoint   TEXT NOT NULL,
    PRIMARY KEY (target_id, port),
    UNIQUE (target_id, deployment, unit, service, endpoint)
);
