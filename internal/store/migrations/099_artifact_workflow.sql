-- The GitHub workflow file whose push run on the default branch reported this
-- artifact, taken from the identity GitHub signed for that run. Empty for every
-- other report.
ALTER TABLE product_artifacts ADD COLUMN workflow TEXT NOT NULL DEFAULT '';
