-- A host-application unit's executor observes the revision its service
-- selector names and the revisions processes below its root are executing.
-- Both are observations, never desired or live state.
ALTER TABLE units ADD COLUMN host_selected_version TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_running_versions TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_running_observed INTEGER NOT NULL DEFAULT 0
    CHECK (host_running_observed IN (0, 1));
ALTER TABLE units ADD COLUMN host_observed_at TEXT;

-- An empty running_version is only "nothing runs" when the executor completed
-- its process observation; otherwise it is unknown.
ALTER TABLE installations ADD COLUMN running_observed INTEGER NOT NULL DEFAULT 0
    CHECK (running_observed IN (0, 1));
