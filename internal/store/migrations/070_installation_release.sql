-- A host-application installation may follow the exact source commit proven
-- by one accepted grouped product release instead of the artifact stream head.
ALTER TABLE installations ADD COLUMN release TEXT NOT NULL DEFAULT '';
