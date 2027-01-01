CREATE TABLE IF NOT EXISTS poorter_refresh_tokens (
	token_hash CHAR(64) NOT NULL,
	user_id VARCHAR(255) NOT NULL,
	client_id VARCHAR(2048) NOT NULL,
	scope TEXT NOT NULL,
	nonce VARCHAR(512) NOT NULL,
	issued_at DATETIME(6) NOT NULL,
	expires_at DATETIME(6) NOT NULL,
	revoked_at DATETIME(6) NULL,
	PRIMARY KEY (token_hash),
	KEY poorter_refresh_tokens_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
