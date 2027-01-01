CREATE TABLE IF NOT EXISTS poorter_identities (
	key_hash TEXT NOT NULL PRIMARY KEY,
	connector TEXT NOT NULL,
	issuer TEXT NOT NULL,
	subject TEXT NOT NULL,
	user_id TEXT NOT NULL,
	type TEXT NOT NULL,
	created_at TEXT NOT NULL
);
