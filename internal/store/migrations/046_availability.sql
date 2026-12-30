CREATE TABLE availability_facts (
    owner       TEXT PRIMARY KEY,
    deployment  TEXT NOT NULL,
    unit        TEXT NOT NULL,
    host        TEXT NOT NULL,
    backend_id  TEXT NOT NULL,
    desired     INTEGER NOT NULL CHECK (desired IN (0, 1)),
    status      TEXT NOT NULL CHECK (status IN ('ready', 'failed')),
    detail      TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
