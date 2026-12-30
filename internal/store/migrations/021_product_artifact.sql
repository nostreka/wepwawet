-- Immutable artifacts reported by bound product repositories. The row is
-- value-free: it records source provenance, registry identity and promotion
-- reconciliation, while repository and forge credentials remain elsewhere.
CREATE TABLE product_artifacts (
    id                       INTEGER PRIMARY KEY,
    repository_id            INTEGER NOT NULL REFERENCES repositories(id),
    source_commit             TEXT    NOT NULL,
    package_path              TEXT    NOT NULL,
    digest                    TEXT    NOT NULL,
    reported_at               TEXT    NOT NULL,
    deployment_repository_id INTEGER REFERENCES repositories(id),
    service                   TEXT,
    pull_request_id           INTEGER,
    promotion_state           TEXT    NOT NULL,
    updated_at                TEXT    NOT NULL,
    UNIQUE (repository_id, source_commit, package_path, digest)
);
