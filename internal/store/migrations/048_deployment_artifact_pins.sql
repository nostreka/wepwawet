-- The accepted deployment document, not the product report ledger, is the
-- authority on which digest each followed package currently selects. Keeping
-- that value-free catalog separately lets status represent an accepted digest
-- whose provenance was never reported.
CREATE TABLE deployment_artifact_pins (
    deployment_id INTEGER NOT NULL REFERENCES deployments(id),
    package_path  TEXT    NOT NULL,
    digest        TEXT    NOT NULL,
    service       TEXT    NOT NULL,
    release_group TEXT    NOT NULL,
    PRIMARY KEY (deployment_id, package_path)
);

-- Retrofit already accepted desired state before the server can accept
-- another revision. validation_detail is the durable value-free validation
-- result and has carried artifact pins since releases were introduced.
INSERT INTO deployment_artifact_pins
    (deployment_id, package_path, digest, service, release_group)
SELECT d.id,
       json_extract(pin.value, '$.package_path'),
       json_extract(pin.value, '$.digest'),
       json_extract(pin.value, '$.service'),
       COALESCE(json_extract(pin.value, '$.release_group'), '')
FROM deployments d
JOIN deployment_revisions revision ON revision.id = d.desired_revision_id
JOIN json_each(CASE WHEN json_valid(revision.validation_detail)
                    THEN COALESCE(json_extract(revision.validation_detail, '$.artifacts'), '[]')
                    ELSE '[]' END) pin;

-- A current ledger row describes provenance only while its exact digest is
-- still selected for that service. An unreported replacement therefore
-- supersedes the old row during the upgrade itself.
UPDATE product_artifacts
SET promotion_state = 'superseded',
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE promotion_state = 'current'
  AND EXISTS (
      SELECT 1
      FROM repositories deployment_repository
      JOIN deployment_artifact_pins pin
        ON pin.deployment_id = deployment_repository.deployment_id
      WHERE deployment_repository.id = product_artifacts.deployment_repository_id
        AND pin.service = product_artifacts.service
  )
  AND NOT EXISTS (
      SELECT 1
      FROM repositories deployment_repository
      JOIN deployment_artifact_pins pin
        ON pin.deployment_id = deployment_repository.deployment_id
      WHERE deployment_repository.id = product_artifacts.deployment_repository_id
        AND pin.service = product_artifacts.service
        AND pin.package_path = product_artifacts.package_path
        AND pin.digest = product_artifacts.digest
  );
