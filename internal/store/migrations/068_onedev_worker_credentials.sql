-- OneDev worker registration belongs to the platform module. Central state
-- keeps only the remote token identity and OpenBao generation; the token value
-- is materialized directly from OneDev into OpenBao and then onto its target.
CREATE TABLE onedev_worker_credentials (
    target_id         TEXT PRIMARY KEY REFERENCES targets(id),
    worker_name       TEXT NOT NULL UNIQUE,
    forge_token_id    INTEGER UNIQUE,
    token_floor_id    INTEGER NOT NULL,
    secret_id         TEXT NOT NULL UNIQUE,
    authority_version INTEGER NOT NULL DEFAULT 0,
    state             TEXT NOT NULL CHECK (state IN ('creating', 'provisioning', 'active')),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
