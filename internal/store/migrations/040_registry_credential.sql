-- The OneDev token behind global/registry-pull is owned by Wepwawet. Its
-- value stays in OneDev and OpenBao; SQLite records only the forge identity
-- needed to reconcile product-scoped Package Reader grants.
CREATE TABLE registry_credentials (
    secret_id      TEXT PRIMARY KEY,
    forge_token_id INTEGER NOT NULL,
    token_name     TEXT NOT NULL UNIQUE,
    state          TEXT NOT NULL CHECK (state IN ('provisioning', 'active')),
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
