-- A resource-server import names the existing logical IAM client whose access
-- tokens it validates. It creates no application, so it carries no client
-- parameter and no credential of its own.
ALTER TABLE secret_declarations ADD COLUMN validates TEXT NOT NULL DEFAULT '';
