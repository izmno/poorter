CREATE TABLE IF NOT EXISTS poorter_signing_keys (
	kid VARCHAR(128) NOT NULL,
	alg VARCHAR(16) NOT NULL,
	signing TINYINT(1) NOT NULL,
	first_key TINYINT(1) NULL,
	public_key TEXT NOT NULL,
	private_key TEXT NOT NULL,
	created_at DATETIME(6) NOT NULL,
	PRIMARY KEY (kid),
	UNIQUE KEY poorter_signing_keys_first (first_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
