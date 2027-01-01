CREATE TABLE IF NOT EXISTS poorter_registered_clients (
	client_id TEXT NOT NULL PRIMARY KEY,
	client_name TEXT NOT NULL,
	application_type TEXT NOT NULL,
	redirect_uris TEXT NOT NULL,
	post_logout_redirect_uris TEXT NOT NULL,
	grant_types TEXT NOT NULL,
	response_types TEXT NOT NULL,
	token_endpoint_auth_method TEXT NOT NULL,
	issued_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL,
	client_secret_hash TEXT NULL,
	registration_access_token_hash TEXT NULL
);
CREATE INDEX IF NOT EXISTS poorter_registered_clients_last_used ON poorter_registered_clients (last_used_at);
