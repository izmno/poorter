CREATE TABLE IF NOT EXISTS poorter_registered_clients (
	client_id VARCHAR(128) NOT NULL,
	client_name TEXT NOT NULL,
	application_type VARCHAR(16) NOT NULL,
	redirect_uris TEXT NOT NULL,
	post_logout_redirect_uris TEXT NOT NULL,
	grant_types TEXT NOT NULL,
	response_types TEXT NOT NULL,
	token_endpoint_auth_method VARCHAR(32) NOT NULL,
	issued_at DATETIME(6) NOT NULL,
	last_used_at DATETIME(6) NOT NULL,
	client_secret_hash CHAR(64) NULL,
	registration_access_token_hash CHAR(64) NULL,
	PRIMARY KEY (client_id),
	KEY poorter_registered_clients_last_used (last_used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
