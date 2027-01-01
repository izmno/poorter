CREATE TABLE IF NOT EXISTS poorter_invites (
	email TEXT NOT NULL PRIMARY KEY,
	created_at TEXT NOT NULL,
	consumed_at TEXT NULL
);
