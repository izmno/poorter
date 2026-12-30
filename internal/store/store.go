// Package store hides MySQL and SQLite behind one storage interface.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	DriverMySQL  = "mysql"
	DriverSQLite = "sqlite"

	migrationsTable    = "poorter_schema_migrations"
	migrateLockName    = "poorter_schema_migrate"
	signingKeyLockName = "poorter_signing_keys"
	openTimeout        = 5 * time.Second
)

// Store is the database handle used by Poorter. Callers do not depend on
// MySQL or SQLite types.
type Store interface {
	Driver() string
	Close() error
	Ping(ctx context.Context) error
	Migrate(ctx context.Context) (applied int, err error)
	Tables(ctx context.Context) ([]string, error)
	AppliedMigrations(ctx context.Context) ([]string, error)
}

// SQLStore is a Store backed by database/sql.
type SQLStore struct {
	driver string
	dsn    string
	db     *sql.DB
}

// Open connects to MySQL or SQLite using driver and a DSN. The DSN is treated
// as a secret: it is never included in returned errors.
func Open(ctx context.Context, driver, dsn string) (*SQLStore, error) {
	driver = strings.TrimSpace(driver)
	if driver != DriverMySQL && driver != DriverSQLite {
		return nil, fmt.Errorf("unknown database type for setting store.driver")
	}
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("missing database DSN for setting store.dsn_env")
	}

	sqlDriver, sqlDSN, err := sqlOpenArgs(driver, dsn)
	if err != nil {
		return nil, sanitizeError(err, dsn)
	}
	if driver == DriverSQLite {
		if err := prepareSQLiteFile(dsn); err != nil {
			return nil, sanitizeError(err, dsn)
		}
	}
	db, err := sql.Open(sqlDriver, sqlDSN)
	if err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot open database: %w", err), dsn)
	}
	db.SetConnMaxLifetime(3 * time.Minute)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(10)

	if ctx == nil {
		ctx = context.Background()
	}
	pingCtx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, sanitizeError(fmt.Errorf("cannot reach database: %w", err), dsn)
	}
	store := &SQLStore{driver: driver, dsn: dsn, db: db}
	if err := store.restrictSQLiteFiles(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func sqlOpenArgs(driver, dsn string) (string, string, error) {
	switch driver {
	case DriverMySQL:
		prepared, err := prepareMySQLDSN(dsn)
		if err != nil {
			return "", "", err
		}
		return "mysql", prepared, nil
	case DriverSQLite:
		return "sqlite", sqliteDSN(dsn), nil
	default:
		return "", "", fmt.Errorf("unknown database type for setting store.driver")
	}
}

func sqliteFilePath(dsn string) string {
	path := strings.TrimSpace(dsn)
	path = strings.TrimPrefix(path, "file:")
	if i := strings.Index(path, "?"); i >= 0 {
		path = path[:i]
	}
	return path
}

func prepareSQLiteFile(dsn string) error {
	path := sqliteFilePath(dsn)
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && filepath.Dir(path) != "." {
		return fmt.Errorf("cannot create SQLite directory")
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create SQLite database file")
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cannot create SQLite database file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("cannot set SQLite database file mode")
	}
	return nil
}

func (s *SQLStore) restrictSQLiteFiles() error {
	if s.driver != DriverSQLite {
		return nil
	}
	path := sqliteFilePath(s.dsn)
	if path == "" || path == ":memory:" {
		return nil
	}
	for _, candidate := range []string{path, path + "-journal", path + "-wal", path + "-shm"} {
		info, err := os.Stat(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("cannot read SQLite database file mode")
		}
		if info.Mode().Perm() != 0o600 {
			if err := os.Chmod(candidate, 0o600); err != nil {
				return fmt.Errorf("cannot set SQLite database file mode")
			}
		}
	}
	return nil
}

func sqliteDSN(dsn string) string {
	if strings.Contains(dsn, "_pragma=") || strings.HasPrefix(dsn, "file:") {
		if strings.Contains(dsn, "_pragma=") {
			return dsn
		}
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)"
	}
	return "file:" + dsn + "?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)"
}

// Driver returns the configured database type.
func (s *SQLStore) Driver() string { return s.driver }

// Close closes the underlying pool.
func (s *SQLStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ping checks that the database is reachable.
func (s *SQLStore) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return sanitizeError(fmt.Errorf("cannot reach database: %w", err), s.dsn)
	}
	return nil
}

// Tables lists table names from the database catalogue.
func (s *SQLStore) Tables(ctx context.Context) ([]string, error) {
	var (
		rows *sql.Rows
		err  error
	)
	switch s.driver {
	case DriverSQLite:
		rows, err = s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = ? AND name NOT LIKE ? ORDER BY name`, "table", "sqlite_%")
	case DriverMySQL:
		rows, err = s.db.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = ? ORDER BY table_name`, "BASE TABLE")
	default:
		return nil, fmt.Errorf("unknown database type for setting store.driver")
	}
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return names, nil
}

// AppliedMigrations returns recorded migration versions in order.
func (s *SQLStore) AppliedMigrations(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM poorter_schema_migrations ORDER BY version`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var versions []string
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return versions, nil
}
