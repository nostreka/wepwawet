ALTER TABLE targets ADD COLUMN public_ipv4 TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN public_ipv6 TEXT NOT NULL DEFAULT '';
ALTER TABLE target_routes ADD COLUMN exposure TEXT NOT NULL DEFAULT 'private'
    CHECK (exposure IN ('private', 'public'));
