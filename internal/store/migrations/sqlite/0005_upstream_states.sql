CREATE TABLE IF NOT EXISTS poorter_upstream_states (
	state_hash TEXT NOT NULL PRIMARY KEY,
	connector TEXT NOT NULL,
	cookie_hash TEXT NOT NULL,
	pkce_verifier TEXT NOT NULL,
	nonce TEXT NOT NULL,
	client_id TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	client_state TEXT NOT NULL,
	has_client_state INTEGER NOT NULL,
	code_challenge TEXT NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	client_nonce TEXT NOT NULL,
	pre_approved INTEGER NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	consumed_at TEXT NULL
);
