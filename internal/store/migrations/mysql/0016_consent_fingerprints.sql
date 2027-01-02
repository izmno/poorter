CREATE TABLE IF NOT EXISTS poorter_consent_fingerprints (
	user_id CHAR(36) NOT NULL,
	client_key CHAR(64) NOT NULL,
	client_id VARCHAR(2048) NOT NULL,
	fingerprint CHAR(64) NOT NULL,
	consented_at DATETIME(6) NOT NULL,
	PRIMARY KEY (user_id, client_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
