-- The selected revision an executor observes is a fact of its own, separate
-- from the revision Wepwawet believes it selected. Recording it is what lets
-- reconciliation notice that a selector was changed or removed locally, and
-- repair it, instead of trusting its own last successful operation forever.
ALTER TABLE installations ADD COLUMN selected_version TEXT NOT NULL DEFAULT '';
