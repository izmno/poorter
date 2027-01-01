CREATE TABLE IF NOT EXISTS poorter_users (
	id CHAR(36) NOT NULL,
	display_name VARCHAR(255) NOT NULL,
	email VARCHAR(320) COLLATE utf8mb4_bin NOT NULL,
	email_verified TINYINT NOT NULL,
	email_trusted TINYINT NOT NULL,
	state VARCHAR(16) NOT NULL,
	created_by VARCHAR(16) NOT NULL,
	created_at DATETIME(6) NOT NULL,
	updated_at DATETIME(6) NOT NULL,
	PRIMARY KEY (id),
	KEY poorter_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
