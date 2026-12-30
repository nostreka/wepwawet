-- The OneDev account approved for one executor. Empty refuses issuance.
ALTER TABLE executors ADD COLUMN onedev_account TEXT NOT NULL DEFAULT '';

-- The account that issued each credential generation. Rows written before this
-- migration stay empty until the controller finds their tokens at the previous
-- global issuer, so revocation never guesses an owner.
ALTER TABLE subject_bindings ADD COLUMN issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE subject_bindings ADD COLUMN pending_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE subject_bindings ADD COLUMN previous_issuer TEXT NOT NULL DEFAULT '';
