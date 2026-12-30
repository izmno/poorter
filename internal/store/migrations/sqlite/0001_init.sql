CREATE TABLE IF NOT EXISTS poorter_schema_migrations (
	version TEXT NOT NULL PRIMARY KEY,
	applied_at TEXT NOT NULL
);
