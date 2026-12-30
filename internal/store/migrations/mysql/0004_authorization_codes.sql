CREATE TABLE IF NOT EXISTS poorter_authorization_codes (
	code_hash CHAR(64) NOT NULL,
	client_id VARCHAR(2048) NOT NULL,
	redirect_uri VARCHAR(2048) NOT NULL,
	code_challenge VARCHAR(128) NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	nonce VARCHAR(512) NOT NULL,
	subject VARCHAR(255) NOT NULL,
	issued_at DATETIME(6) NOT NULL,
	expires_at DATETIME(6) NOT NULL,
	consumed_at DATETIME(6) NULL,
	revoked_at DATETIME(6) NULL,
	PRIMARY KEY (code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
