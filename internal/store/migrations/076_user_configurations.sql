-- Ordinary user configurations share installation provenance and the executor
-- lane without inheriting agent capabilities or bindings.
ALTER TABLE installations ADD COLUMN user_configuration TEXT NOT NULL DEFAULT '';
