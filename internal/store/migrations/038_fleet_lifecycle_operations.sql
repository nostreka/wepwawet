ALTER TABLE service_grant_run_participants
ADD COLUMN operation_type TEXT NOT NULL DEFAULT 'unit.activate'
CHECK (operation_type IN ('unit.activate', 'unit.retire'));
