-- An optional release-level assertion groups the packages a product builds from
-- one source commit. The column is a derived deployment fact re-stamped on every
-- promotion and revision acceptance, so a release group can be declared later
-- without rewriting or rebinding the ledger entries already recorded.
ALTER TABLE product_artifacts ADD COLUMN release_group TEXT NOT NULL DEFAULT '';
