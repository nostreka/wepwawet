ALTER TABLE ssh_policy_catalog ADD COLUMN maintenance_observer_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_policy_catalog ADD COLUMN maintenance_observer_base64 TEXT NOT NULL DEFAULT '';
