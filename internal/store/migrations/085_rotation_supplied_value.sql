-- A rotation whose next generation is an operator-supplied value. The mode is
-- fixed when the plan is recorded: resume observes that generation and never
-- mints one in its place.
ALTER TABLE secret_rotations ADD COLUMN supplied_value INTEGER NOT NULL DEFAULT 0;
