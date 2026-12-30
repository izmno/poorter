CREATE TABLE IF NOT EXISTS poorter_signing_keys (
	kid TEXT NOT NULL PRIMARY KEY,
	alg TEXT NOT NULL,
	signing INTEGER NOT NULL,
	first_key INTEGER UNIQUE,
	public_key TEXT NOT NULL,
	private_key TEXT NOT NULL,
	created_at TEXT NOT NULL
);
