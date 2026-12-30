-- A promotion can target one unit's own compose_env image instead of the
-- service image every unit shares. An empty unit is that deployment-wide
-- scope, which is what every existing pin and open promotion has.
ALTER TABLE product_artifacts ADD COLUMN unit TEXT NOT NULL DEFAULT '';
ALTER TABLE deployment_artifact_pins ADD COLUMN unit TEXT NOT NULL DEFAULT '';
