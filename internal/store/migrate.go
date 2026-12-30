package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"
)

//go:embed migrations/mysql/*.sql migrations/sqlite/*.sql
var migrationFS embed.FS

// Migration is one ordered schema change shipped with the binary.
type Migration struct {
	Version string
	SQL     string
}

// Migrate applies every pending shipped migration in order and returns how
// many were applied. A failed migration is not recorded.
func (s *SQLStore) Migrate(ctx context.Context) (int, error) {
	migrations, err := shippedMigrations(s.driver)
	if err != nil {
		return 0, err
	}
	for _, migration := range migrations {
		if err := validateMigration(s.driver, migration); err != nil {
			return 0, err
		}
	}
	return s.migrate(ctx, migrations)
}

func (s *SQLStore) migrate(ctx context.Context, migrations []Migration) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, sanitizeError(fmt.Errorf("cannot reach database: %w", err), s.dsn)
	}
	defer func() { _ = conn.Close() }()

	unlock, err := s.lockMigrate(ctx, conn)
	if err != nil {
		return 0, err
	}
	ok := false
	defer func() { unlock(ok) }()

	if err := s.ensureMigrationsTable(ctx, conn); err != nil {
		return 0, err
	}
	applied, err := s.appliedSet(ctx, conn)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, migration := range migrations {
		if err := validateMigration(s.driver, migration); err != nil {
			return count, err
		}
		if applied[migration.Version] {
			continue
		}
		if err := s.applyMigration(ctx, conn, migration); err != nil {
			return count, err
		}
		if err := s.restrictSQLiteFiles(); err != nil {
			return count, err
		}
		applied[migration.Version] = true
		count++
	}
	ok = true
	return count, nil
}

func shippedMigrations(driver string) ([]Migration, error) {
	dir := path.Join("migrations", driver)
	entries, err := fs.ReadDir(migrationFS, dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read migrations")
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	out := make([]Migration, 0, len(names))
	for _, name := range names {
		body, err := migrationFS.ReadFile(path.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("cannot read migrations")
		}
		out = append(out, Migration{
			Version: strings.TrimSuffix(name, ".sql"),
			SQL:     string(body),
		})
	}
	return out, nil
}

func validateMigration(driver string, migration Migration) error {
	if strings.TrimSpace(migration.Version) == "" {
		return fmt.Errorf("migration version is empty")
	}
	stmts := splitSQL(migration.SQL)
	if len(stmts) == 0 {
		return fmt.Errorf("migration %s has no statements", migration.Version)
	}
	if driver == DriverMySQL {
		if err := validateMySQLMigration(migration, stmts); err != nil {
			return err
		}
	}
	for _, stmt := range stmts {
		if err := rejectUnprefixedTable(stmt); err != nil {
			return err
		}
	}
	return nil
}

// MySQL auto-commits DDL, so each MySQL migration must be one statement that
// can be retried after a failure without leaving an unrecorded partial change.
func validateMySQLMigration(migration Migration, stmts []string) error {
	if len(stmts) != 1 {
		return fmt.Errorf("MySQL migration %s must contain one idempotent statement", migration.Version)
	}
	if !mysqlStatementIdempotent(stmts[0]) {
		return fmt.Errorf("MySQL migration %s must be idempotent", migration.Version)
	}
	return nil
}

func mysqlStatementIdempotent(stmt string) bool {
	upper := strings.ToUpper(strings.Join(strings.Fields(stmt), " "))
	return strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") ||
		strings.HasPrefix(upper, "DROP TABLE IF EXISTS ")
}

func rejectUnprefixedTable(stmt string) error {
	names, required := tableNamesFromStatement(stmt)
	if required && len(names) == 0 {
		return fmt.Errorf("migration names a table without the poorter_ prefix")
	}
	for _, name := range names {
		if name == "" || !strings.HasPrefix(strings.ToLower(name), "poorter_") {
			return fmt.Errorf("migration names a table without the poorter_ prefix")
		}
	}
	return nil
}

func tableNamesFromStatement(stmt string) ([]string, bool) {
	trimmed := strings.TrimSpace(stmt)
	upper := strings.ToUpper(strings.Join(strings.Fields(trimmed), " "))
	switch {
	case strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS "):
		return []string{tableNameToken(afterKeyword(trimmed, "CREATE TABLE IF NOT EXISTS"))}, true
	case strings.HasPrefix(upper, "CREATE TABLE "):
		return []string{tableNameToken(afterKeyword(trimmed, "CREATE TABLE"))}, true
	case strings.HasPrefix(upper, "DROP TABLE IF EXISTS "):
		return tableNameList(afterKeyword(trimmed, "DROP TABLE IF EXISTS")), true
	case strings.HasPrefix(upper, "DROP TABLE "):
		return tableNameList(afterKeyword(trimmed, "DROP TABLE")), true
	case strings.HasPrefix(upper, "ALTER TABLE "):
		return []string{tableNameToken(afterKeyword(trimmed, "ALTER TABLE"))}, true
	case strings.HasPrefix(upper, "INSERT INTO "):
		return []string{tableNameToken(afterKeyword(trimmed, "INSERT INTO"))}, true
	case strings.HasPrefix(upper, "REPLACE INTO "):
		return []string{tableNameToken(afterKeyword(trimmed, "REPLACE INTO"))}, true
	case strings.HasPrefix(upper, "UPDATE "):
		return []string{tableNameToken(afterKeyword(trimmed, "UPDATE"))}, true
	case strings.HasPrefix(upper, "DELETE FROM "):
		return []string{tableNameToken(afterKeyword(trimmed, "DELETE FROM"))}, true
	case strings.HasPrefix(upper, "TRUNCATE TABLE "):
		return []string{tableNameToken(afterKeyword(trimmed, "TRUNCATE TABLE"))}, true
	case strings.HasPrefix(upper, "TRUNCATE "):
		return []string{tableNameToken(afterKeyword(trimmed, "TRUNCATE"))}, true
	case strings.HasPrefix(upper, "RENAME TABLE "):
		return renameTableNames(afterKeyword(trimmed, "RENAME TABLE")), true
	case strings.Contains(upper, " INDEX ") && (strings.HasPrefix(upper, "CREATE ") || strings.HasPrefix(upper, "DROP ")):
		return indexTableNames(trimmed), true
	default:
		return nil, false
	}
}

func afterKeyword(stmt, keyword string) string {
	fields := strings.Fields(stmt)
	want := strings.Fields(keyword)
	if len(fields) < len(want) {
		return ""
	}
	return strings.TrimSpace(stmt[indexAfterFields(stmt, len(want)):])
}

func indexAfterFields(stmt string, n int) int {
	seen := 0
	inField := false
	for i, r := range stmt {
		if r == ' ' || r == '\n' || r == '\t' {
			if inField {
				seen++
				inField = false
				if seen == n {
					return i
				}
			}
			continue
		}
		inField = true
	}
	return len(stmt)
}

func tableNameList(rest string) []string {
	var names []string
	for _, part := range strings.Split(rest, ",") {
		name := tableNameToken(part)
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func renameTableNames(rest string) []string {
	var names []string
	for _, part := range strings.Split(rest, ",") {
		sides := strings.Split(part, " TO ")
		if len(sides) != 2 {
			sides = strings.Split(strings.ToUpper(part), " TO ")
			if len(sides) != 2 {
				continue
			}
			// Re-split the original part using a case-insensitive TO.
			idx := strings.Index(strings.ToUpper(part), " TO ")
			sides = []string{part[:idx], part[idx+4:]}
		}
		names = append(names, tableNameToken(sides[0]), tableNameToken(sides[1]))
	}
	return names
}

func indexTableNames(stmt string) []string {
	upper := strings.ToUpper(stmt)
	idx := strings.Index(upper, " ON ")
	if idx < 0 {
		return nil
	}
	return []string{tableNameToken(stmt[idx+4:])}
}

func tableNameToken(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if rest[0] == '`' || rest[0] == '"' || rest[0] == '[' {
		end := strings.IndexAny(rest[1:], "`\"]")
		if end < 0 {
			return ""
		}
		return rest[1 : 1+end]
	}
	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == '(' || r == '\n' || r == '\t'
	})
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], "`\"[]")
}

func (s *SQLStore) ensureMigrationsTable(ctx context.Context, conn *sql.Conn) error {
	stmt := sqliteMigrationsTableSQL
	if s.driver == DriverMySQL {
		stmt = mysqlMigrationsTableSQL
	}
	if _, err := conn.ExecContext(ctx, stmt); err != nil {
		return sanitizeError(fmt.Errorf("cannot create migration table: %w", err), s.dsn)
	}
	return nil
}

const sqliteMigrationsTableSQL = `CREATE TABLE IF NOT EXISTS poorter_schema_migrations (
	version TEXT NOT NULL PRIMARY KEY,
	applied_at TEXT NOT NULL
)`

const mysqlMigrationsTableSQL = `CREATE TABLE IF NOT EXISTS poorter_schema_migrations (
	version VARCHAR(255) NOT NULL PRIMARY KEY,
	applied_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

func (s *SQLStore) appliedSet(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, `SELECT version FROM poorter_schema_migrations`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	applied := map[string]bool{}
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return applied, nil
}

func (s *SQLStore) applyMigration(ctx context.Context, conn *sql.Conn, migration Migration) error {
	if s.driver == DriverSQLite {
		return s.applyMigrationOnConn(ctx, conn, migration)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot start migration: %w", err), s.dsn)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	for _, stmt := range splitSQL(migration.SQL) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return sanitizeError(fmt.Errorf("migration %s failed: %w", migration.Version, err), s.dsn)
		}
	}
	appliedAt := migrationTimestamp()
	if _, err := tx.ExecContext(ctx, `INSERT INTO poorter_schema_migrations (version, applied_at) VALUES (?, ?)`, migration.Version, appliedAt); err != nil {
		return sanitizeError(fmt.Errorf("cannot record migration %s: %w", migration.Version, err), s.dsn)
	}
	if err := tx.Commit(); err != nil {
		return sanitizeError(fmt.Errorf("cannot commit migration %s: %w", migration.Version, err), s.dsn)
	}
	committed = true
	return nil
}

func (s *SQLStore) applyMigrationOnConn(ctx context.Context, conn *sql.Conn, migration Migration) error {
	for _, stmt := range splitSQL(migration.SQL) {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return sanitizeError(fmt.Errorf("migration %s failed: %w", migration.Version, err), s.dsn)
		}
	}
	appliedAt := migrationTimestamp()
	if _, err := conn.ExecContext(ctx, `INSERT INTO poorter_schema_migrations (version, applied_at) VALUES (?, ?)`, migration.Version, appliedAt); err != nil {
		return sanitizeError(fmt.Errorf("cannot record migration %s: %w", migration.Version, err), s.dsn)
	}
	return nil
}

func (s *SQLStore) lockMigrate(ctx context.Context, conn *sql.Conn) (func(bool), error) {
	switch s.driver {
	case DriverMySQL:
		return s.lockMySQL(ctx, conn)
	case DriverSQLite:
		return s.lockSQLite(ctx, conn)
	default:
		return nil, fmt.Errorf("unknown database type for setting store.driver")
	}
}

func (s *SQLStore) lockMySQL(ctx context.Context, conn *sql.Conn) (func(bool), error) {
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, migrateLockName, 30).Scan(&got); err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot lock migrations: %w", err), s.dsn)
	}
	if !got.Valid || got.Int64 != 1 {
		return nil, fmt.Errorf("cannot lock migrations")
	}
	return func(bool) {
		_, _ = conn.ExecContext(context.Background(), `SELECT RELEASE_LOCK(?)`, migrateLockName)
	}, nil
}

func (s *SQLStore) lockSQLite(ctx context.Context, conn *sql.Conn) (func(bool), error) {
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout = 30000`); err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot lock migrations: %w", err), s.dsn)
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot lock migrations: %w", err), s.dsn)
	}
	return func(ok bool) {
		if ok {
			_, _ = conn.ExecContext(context.Background(), `COMMIT`)
			return
		}
		_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
	}, nil
}

func migrationTimestamp() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05.999999")
}

func splitSQL(script string) []string {
	var cleaned strings.Builder
	for _, line := range strings.Split(script, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "--") {
			continue
		}
		cleaned.WriteString(line)
		cleaned.WriteByte('\n')
	}
	var stmts []string
	for _, part := range strings.Split(cleaned.String(), ";") {
		stmt := strings.TrimSpace(part)
		if stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}
