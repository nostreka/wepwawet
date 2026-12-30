-- Product publishers follow the repository's current default branch and may
-- additionally publish from explicitly configured release branches. Existing
-- publishers keep their previous default-branch-only authorization.
ALTER TABLE repository_publishers
    ADD COLUMN extra_branches TEXT NOT NULL DEFAULT '';
