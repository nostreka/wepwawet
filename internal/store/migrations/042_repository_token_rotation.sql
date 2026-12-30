CREATE TABLE repository_token_rotations (
    id                         TEXT    PRIMARY KEY,
    repository_id              INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    previous_token_id          TEXT    NOT NULL,
    previous_token_verifier    TEXT    NOT NULL,
    previous_authority_version INTEGER NOT NULL CHECK (previous_authority_version > 0),
    token_id                   TEXT    NOT NULL UNIQUE,
    token_verifier             TEXT    NOT NULL,
    authority_version          INTEGER NOT NULL CHECK (authority_version > previous_authority_version),
    overlap_duration_ns        INTEGER NOT NULL CHECK (overlap_duration_ns > 0),
    overlap_started_at         TEXT,
    overlap_until              TEXT,
    revoked_at                 TEXT,
    completed_at               TEXT,
    created_at                 TEXT    NOT NULL,
    CHECK ((overlap_started_at IS NULL) = (overlap_until IS NULL)),
    CHECK (revoked_at IS NULL OR overlap_started_at IS NOT NULL),
    CHECK (completed_at IS NULL OR revoked_at IS NOT NULL)
);

CREATE UNIQUE INDEX one_active_repository_token_rotation
ON repository_token_rotations(repository_id)
WHERE completed_at IS NULL;
