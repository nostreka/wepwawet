-- An interactive OIDC client declares one or more exact redirect URIs, so the
-- declaration holds the list in one column, newline separated because a route
-- path may itself contain a comma. Every existing value is already a one-entry
-- list.
ALTER TABLE secret_declarations RENAME COLUMN redirect TO redirects;
