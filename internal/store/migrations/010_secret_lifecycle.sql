-- Value-free desired-state record of one owned secret declaration. This is the
-- catalog's logical resource: identity, cardinality and lifecycle state. The
-- concrete generations stay in secret_instances and no value lands in either.
CREATE TABLE secret_declarations (
    deployment_id INTEGER NOT NULL REFERENCES deployments(id),
    secret_id     TEXT    NOT NULL,
    scope         TEXT    NOT NULL CHECK (scope IN ('deployment', 'unit')),
    state         TEXT    NOT NULL CHECK (state IN ('active', 'retired')),
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL,
    PRIMARY KEY (deployment_id, secret_id)
);

-- The current desired revision is the authority on what a deployment declares,
-- so it is the backfill source: it covers secrets that were declared but never
-- generated or activated, and it is the only place a lifecycle state was ever
-- recorded. A revision predating the state field declares active.
INSERT INTO secret_declarations (deployment_id, secret_id, scope, state, created_at, updated_at)
SELECT d.id,
       json_extract(declaration.value, '$.id'),
       json_extract(declaration.value, '$.scope'),
       COALESCE(json_extract(declaration.value, '$.state'), 'active'),
       strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
       strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
FROM deployments d
JOIN deployment_revisions v ON v.id = d.desired_revision_id
JOIN json_each(CASE WHEN json_valid(v.validation_detail)
                    THEN COALESCE(json_extract(v.validation_detail, '$.secrets'), '[]')
                    ELSE '[]' END) declaration;

-- Fallback for material that exists without a matching desired declaration, so
-- authority material can never end up with nothing recording that it exists.
-- Here the instance rows are the only evidence of cardinality: when they
-- disagree there is no authority to reconcile them, so scope resolves to NULL
-- and this migration fails rather than guessing which one is real.
INSERT INTO secret_declarations (deployment_id, secret_id, scope, state, created_at, updated_at)
SELECT i.deployment_id, i.secret_id,
       CASE WHEN COUNT(DISTINCT i.scope) = 1 THEN MIN(i.scope) END,
       'active',
       strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
       strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
FROM secret_instances i
WHERE NOT EXISTS (SELECT 1 FROM secret_declarations c
                  WHERE c.deployment_id = i.deployment_id AND c.secret_id = i.secret_id)
GROUP BY i.deployment_id, i.secret_id;
