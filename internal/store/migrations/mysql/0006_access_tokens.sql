CREATE TABLE IF NOT EXISTS poorter_access_tokens (
	jti VARCHAR(64) NOT NULL,
	code_hash CHAR(64) NOT NULL,
	expires_at DATETIME(6) NOT NULL,
	revoked_at DATETIME(6) NULL,
	PRIMARY KEY (jti),
	KEY poorter_access_tokens_code_hash (code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
