-- Record the project-scoped OneDev pull request number alongside OneDev's
-- internal pull request id so status and read views display true references
-- (for example #2) and links instead of internal ids.
ALTER TABLE product_artifacts ADD COLUMN pull_request_number INTEGER;

-- Any active promotion or current provenance for a service that the accepted
-- deployment revision no longer pins is orphaned. Supersede it on upgrade so
-- removed services stop reporting promotion=open without deleting ledger
-- history; pull_request_id stays on the row so startup reconciliation can
-- backfill pull_request_number.
UPDATE product_artifacts
SET promotion_state = 'superseded',
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE promotion_state IN ('open', 'auto_merge', 'merged', 'current')
  AND EXISTS (
      SELECT 1
      FROM repositories deployment_repository
      JOIN deployments deployment
        ON deployment.id = deployment_repository.deployment_id
      WHERE deployment_repository.id = product_artifacts.deployment_repository_id
        AND deployment.desired_revision_id IS NOT NULL
  )
  AND NOT EXISTS (
      SELECT 1
      FROM repositories deployment_repository
      JOIN deployment_artifact_pins pin
        ON pin.deployment_id = deployment_repository.deployment_id
      WHERE deployment_repository.id = product_artifacts.deployment_repository_id
        AND pin.service = product_artifacts.service
  );
