-- Existing interactive OIDC declarations are Web applications. Persist that
-- default explicitly while allowing new consumers to select native behavior.
ALTER TABLE secret_declarations ADD COLUMN application_type TEXT NOT NULL DEFAULT '';

UPDATE secret_declarations
SET application_type = 'web'
WHERE redirects <> '';
