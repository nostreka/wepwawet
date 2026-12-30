-- Structured resource catalog. A service_endpoint is a target-local export of
-- one declared listener; password remains the scalar default so existing rows
-- keep their meaning. endpoint and port are empty on every other type.
ALTER TABLE secret_declarations ADD COLUMN type TEXT NOT NULL DEFAULT 'password';
ALTER TABLE secret_declarations ADD COLUMN endpoint TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN port INTEGER NOT NULL DEFAULT 0;
