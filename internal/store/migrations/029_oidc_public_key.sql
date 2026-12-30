-- OIDC issuer public material travels with the declaration so the adapter
-- can consume it. Imports still reject the field at the contract.
ALTER TABLE secret_declarations ADD COLUMN public_key TEXT NOT NULL DEFAULT '';
