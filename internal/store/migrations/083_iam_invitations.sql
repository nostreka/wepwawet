CREATE TABLE iam_invitations (
 issuer TEXT NOT NULL,
 user_id TEXT NOT NULL,
 requested_at TEXT NOT NULL,
 sent_at TEXT NOT NULL DEFAULT '',
 PRIMARY KEY (issuer, user_id)
);
