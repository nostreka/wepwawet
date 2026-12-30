CREATE TABLE generic_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    family TEXT NOT NULL,
    version TEXT NOT NULL,
    variant TEXT NOT NULL,
    origin TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    repository_id INTEGER REFERENCES repositories (id) ON DELETE SET NULL,
    repository_path TEXT NOT NULL DEFAULT '',
    source_commit TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    origin_url TEXT NOT NULL DEFAULT '',
    importer TEXT NOT NULL DEFAULT '',
    upstream_checksum TEXT NOT NULL DEFAULT '',
    superseded_at TEXT,
    UNIQUE (family, version, variant)
);

CREATE INDEX generic_artifacts_stream ON generic_artifacts (family, variant, origin, ordinal);
CREATE INDEX generic_artifacts_digest ON generic_artifacts (digest);

CREATE TABLE artifact_blobs (
    digest TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
