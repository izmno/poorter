CREATE TABLE IF NOT EXISTS poorter_upstream_states (
	state_hash CHAR(64) NOT NULL,
	connector VARCHAR(64) NOT NULL,
	cookie_hash CHAR(64) NOT NULL,
	pkce_verifier VARCHAR(128) NOT NULL,
	nonce VARCHAR(128) NOT NULL,
	client_id VARCHAR(2048) NOT NULL,
	redirect_uri VARCHAR(2048) NOT NULL,
	client_state TEXT NOT NULL,
	has_client_state TINYINT NOT NULL,
	code_challenge VARCHAR(128) NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	client_nonce VARCHAR(512) NOT NULL,
	created_at DATETIME(6) NOT NULL,
	expires_at DATETIME(6) NOT NULL,
	consumed_at DATETIME(6) NULL,
	PRIMARY KEY (state_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
