-- One product repository's explicit move from a manually owned publishing
-- identity to a Wepwawet-issued one. Wepwawet never holds the prior value, so
-- the prior credential is recorded by name alone: the job secret that carried
-- it, and the OneDev access token that is its external identity.
--
-- The row is the resume anchor for the whole handoff and is written before the
-- new identity is issued, so a retry finishes the replacement already in
-- flight instead of issuing a second publisher. proven_at records that the new
-- credential was exercised against the registry, revoked_at that the prior
-- external identity is gone; a row carrying both is what makes the escrowed
-- 1Password item safe to delete or reduce to a value-free pointer.
CREATE TABLE publisher_replacements (
    repository_id    INTEGER PRIMARY KEY REFERENCES repositories(id),
    prior_secret     TEXT NOT NULL,
    prior_token_name TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    proven_at        TEXT,
    revoked_at       TEXT
);
