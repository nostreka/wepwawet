-- Latest value-free process/socket snapshot, owned by the reporting executor.
ALTER TABLE installations ADD COLUMN runtime_ingress TEXT NOT NULL DEFAULT '{}';
ALTER TABLE units ADD COLUMN runtime_ingress TEXT NOT NULL DEFAULT '{}';
