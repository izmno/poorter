CREATE TABLE IF NOT EXISTS poorter_access_tokens (
	jti TEXT NOT NULL PRIMARY KEY,
	code_hash TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	revoked_at TEXT NULL
);
