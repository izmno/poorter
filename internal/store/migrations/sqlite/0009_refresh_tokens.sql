CREATE TABLE IF NOT EXISTS poorter_refresh_tokens (
	token_hash TEXT NOT NULL PRIMARY KEY,
	grant_id TEXT NOT NULL,
	client_id TEXT NOT NULL,
	subject TEXT NOT NULL,
	scope TEXT NOT NULL,
	resource TEXT NOT NULL,
	nonce TEXT NOT NULL,
	auth_time TEXT NULL,
	grant_created_at TEXT NOT NULL,
	issued_at TEXT NOT NULL,
	consumed_at TEXT NULL,
	revoked_at TEXT NULL
);
