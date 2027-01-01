CREATE TABLE IF NOT EXISTS poorter_identities (
	key_hash CHAR(64) NOT NULL,
	connector VARCHAR(64) NOT NULL,
	issuer VARCHAR(512) NOT NULL,
	subject VARCHAR(255) NOT NULL,
	user_id CHAR(36) NOT NULL,
	type VARCHAR(32) NOT NULL,
	created_at DATETIME(6) NOT NULL,
	PRIMARY KEY (key_hash),
	KEY poorter_identities_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
