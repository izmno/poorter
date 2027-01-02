CREATE TABLE IF NOT EXISTS poorter_consent_fingerprints (
	user_id TEXT NOT NULL,
	client_key TEXT NOT NULL,
	client_id TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	consented_at TEXT NOT NULL,
	PRIMARY KEY (user_id, client_key)
);
