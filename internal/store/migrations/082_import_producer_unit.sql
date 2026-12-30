-- A password export may be unit-scoped, so an import names which producer unit
-- it consumes: `deployment/<producer>/<unit>/<secret>`. The unit lives in its
-- own column rather than inside import_id, because import_id is still parsed as
-- `deployment/<deployment>/<secret>` by Go callers and by the database-coverage
-- join in SQL. An empty value is the ordinary deployment-scoped import and
-- keeps its existing behaviour.
ALTER TABLE secret_declarations ADD COLUMN producer_unit TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_grants ADD COLUMN producer_unit TEXT NOT NULL DEFAULT '';
