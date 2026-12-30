CREATE TABLE IF NOT EXISTS poorter_authorization_codes (
	code_hash TEXT NOT NULL PRIMARY KEY,
	client_id TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	nonce TEXT NOT NULL,
	subject TEXT NOT NULL,
	issued_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	consumed_at TEXT NULL,
	revoked_at TEXT NULL
);
