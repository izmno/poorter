CREATE TABLE IF NOT EXISTS poorter_sessions (
	session_hash CHAR(64) NOT NULL,
	user_id CHAR(36) NOT NULL,
	created_at DATETIME(6) NOT NULL,
	last_used_at DATETIME(6) NOT NULL,
	auth_time DATETIME(6) NOT NULL,
	revoked_at DATETIME(6) NULL,
	PRIMARY KEY (session_hash),
	KEY poorter_sessions_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
