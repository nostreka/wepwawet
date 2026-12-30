ALTER TABLE ssh_policy_catalog ADD COLUMN offline_host_ca TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_policy_catalog ADD COLUMN online_host_ca TEXT NOT NULL DEFAULT '';
