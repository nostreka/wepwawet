-- Agent installations share the executor lane and generic artifact transport
-- with host applications, but carry configuration and binding provenance of
-- their own. Existing host-application rows keep their empty defaults.
ALTER TABLE installations ADD COLUMN configuration TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN requested_capabilities TEXT NOT NULL DEFAULT '[]';
ALTER TABLE installations ADD COLUMN desired_source_commit TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN desired_binding_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN live_source_commit TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN live_binding_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN observed_source_commit TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN observed_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE installations ADD COLUMN observed_binding_digest TEXT NOT NULL DEFAULT '';
