ALTER TABLE targets ADD COLUMN revoked_at TEXT;

-- One row is the durable authorization and restart point for replacing one
-- already-bound disposable host. The authority uniqueness keeps destructive
-- provider work serialized per hypervisor.
CREATE TABLE platform_host_replacements (
    resource        TEXT PRIMARY KEY,
    authority       TEXT NOT NULL UNIQUE,
    phase           TEXT NOT NULL CHECK (phase IN (
                        'requested', 'credentials_revoked',
                        'provider_absent', 'recreating')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    detail          TEXT NOT NULL DEFAULT '',
    requested_at    TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
