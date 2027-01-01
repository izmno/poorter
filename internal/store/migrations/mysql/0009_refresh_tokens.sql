CREATE TABLE IF NOT EXISTS poorter_refresh_tokens (
	token_hash CHAR(64) NOT NULL,
	grant_id CHAR(64) NOT NULL,
	client_id VARCHAR(2048) NOT NULL,
	subject VARCHAR(255) NOT NULL,
	scope TEXT NOT NULL,
	resource TEXT NOT NULL,
	nonce VARCHAR(512) NOT NULL,
	auth_time DATETIME(6) NULL,
	grant_created_at DATETIME(6) NOT NULL,
	issued_at DATETIME(6) NOT NULL,
	consumed_at DATETIME(6) NULL,
	revoked_at DATETIME(6) NULL,
	PRIMARY KEY (token_hash),
	KEY poorter_refresh_tokens_grant_id (grant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
