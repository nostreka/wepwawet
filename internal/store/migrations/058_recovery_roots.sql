-- The root-of-trust manifest digest a generation carries. It is what a
-- printed sheet authorizes, so the control plane can tell which published
-- and read-back capsules hold a candidate's exact sealed set.
ALTER TABLE recovery_seed_assemblies ADD COLUMN root_of_trust_sha256 TEXT NOT NULL DEFAULT '';

-- One row per physical recovery root generation. A candidate becomes active
-- only through the activation phrase printed on its sheet, and only once a
-- generation carrying its sealed set has been read back from both
-- repositories; the previously active root is superseded in the same step.
CREATE TABLE recovery_roots (
    generation           TEXT PRIMARY KEY,
    root_of_trust_sha256 TEXT NOT NULL,
    recipient            TEXT NOT NULL,
    synthetic            INTEGER NOT NULL DEFAULT 0,
    activation_phrase    TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('candidate', 'active', 'superseded', 'discarded')),
    registered_at        TEXT NOT NULL,
    activated_at         TEXT NOT NULL DEFAULT '',
    retired_at           TEXT NOT NULL DEFAULT ''
);
