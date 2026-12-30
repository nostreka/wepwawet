ALTER TABLE units ADD COLUMN state TEXT NOT NULL DEFAULT 'active'
    CHECK (state IN ('active', 'retired'));
-- Every deployment predating this migration is a verified stateless pilot.
-- Once a later revision declares durable storage, the store keeps this false.
ALTER TABLE units ADD COLUMN stateless INTEGER NOT NULL DEFAULT 1
    CHECK (stateless IN (0, 1));
ALTER TABLE units ADD COLUMN retired_at TEXT;
ALTER TABLE units ADD COLUMN retired_revision_id INTEGER REFERENCES deployment_revisions(id);
ALTER TABLE units ADD COLUMN purge_started_at TEXT;
ALTER TABLE units ADD COLUMN purged_at TEXT;
