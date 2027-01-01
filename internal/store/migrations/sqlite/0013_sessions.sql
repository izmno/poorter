CREATE TABLE IF NOT EXISTS poorter_sessions (
	session_hash TEXT NOT NULL PRIMARY KEY,
	user_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL,
	auth_time TEXT NOT NULL,
	revoked_at TEXT NULL
);
