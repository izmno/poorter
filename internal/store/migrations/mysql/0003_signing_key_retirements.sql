CREATE TABLE IF NOT EXISTS poorter_signing_key_retirements (
	kid VARCHAR(128) NOT NULL,
	retired_at DATETIME(6) NOT NULL,
	PRIMARY KEY (kid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
