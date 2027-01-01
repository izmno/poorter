CREATE TABLE IF NOT EXISTS poorter_users (
	id TEXT NOT NULL PRIMARY KEY,
	display_name TEXT NOT NULL,
	email TEXT NOT NULL,
	email_verified INTEGER NOT NULL,
	email_trusted INTEGER NOT NULL,
	state TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
