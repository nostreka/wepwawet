-- A bound product repository's OneDev package publisher. The retrievable value
-- lives in the authority; SQLite keeps only where that value lives, which
-- generation is live, and the forge identity to revoke when the repository is
-- unbound. A repository holds at most one publisher, and a deployment child
-- holds none because it submits revisions instead of publishing packages.
CREATE TABLE repository_publishers (
    repository_id     INTEGER PRIMARY KEY REFERENCES repositories(id),
    forge_token_id    INTEGER NOT NULL UNIQUE,
    token_name        TEXT    NOT NULL UNIQUE,
    authority_path    TEXT    NOT NULL UNIQUE,
    authority_version INTEGER NOT NULL,
    issued_at         TEXT    NOT NULL
);
