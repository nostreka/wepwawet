-- granted_generation is the generation last materialized. Bumping generation
-- authorises a replacement without clearing granted_at/payload, so a failed
-- activation remains due-query-safe: the row is not due again until the new
-- generation is granted.
ALTER TABLE secret_leases ADD COLUMN granted_generation INTEGER NOT NULL DEFAULT 0;
