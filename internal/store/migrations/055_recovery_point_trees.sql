-- A capture source is one or more declared trees, and each tree is its own
-- repository snapshot beneath the shared recovery-point tag. The snapshot a
-- destination holds is therefore per tree, not per destination: one column on
-- the destination row could only ever name one of them, and a point whose
-- repository silently replaced any one tree must fail its proof.
CREATE TABLE recovery_point_tree_snapshots (
    point_id    TEXT NOT NULL,
    destination TEXT NOT NULL,
    tree        TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    PRIMARY KEY (point_id, destination, tree),
    FOREIGN KEY (point_id, destination)
        REFERENCES recovery_point_destinations (point_id, destination)
);

ALTER TABLE recovery_point_destinations DROP COLUMN snapshot_id;
