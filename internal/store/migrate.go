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

// ShippedMigrations returns the migrations embedded for driver.
func ShippedMigrations(driver string) ([]Migration, error) {
	return shippedMigrations(driver)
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
	upper := strings.ToUpper(strings.Join(strings.Fields(stripSQLComments(stmt)), " "))
	if strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") ||
		strings.HasPrefix(upper, "DROP TABLE IF EXISTS ") {
		return true
	}
	return strings.HasPrefix(upper, "ALTER TABLE ") && strings.Contains(upper, " ADD COLUMN ")
}

func rejectUnprefixedTable(stmt string) error {
	names, err := tableNamesFromStatement(stmt)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("migration statement kind cannot be classified")
	}
	for _, name := range names {
		if name == "" || !strings.HasPrefix(strings.ToLower(name), "poorter_") {
			return fmt.Errorf("migration names a table without the poorter_ prefix")
		}
	}
	return nil
}

func tableNamesFromStatement(stmt string) ([]string, error) {
	tokens := sqlTokens(stripSQLComments(stmt))
	if len(tokens) == 0 {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	switch tokens[0] {
	case "CREATE":
		return createTableNames(tokens)
	case "DROP":
		return dropTableNames(tokens)
	case "ALTER":
		return alterTableNames(tokens)
	case "INSERT", "REPLACE":
		return insertTableNames(tokens)
	case "UPDATE":
		return updateTableNames(tokens)
	case "DELETE":
		return deleteTableNames(tokens)
	case "TRUNCATE":
		return truncateTableNames(tokens)
	case "RENAME":
		return renameTableNames(tokens)
	default:
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
}

func createTableNames(tokens []string) ([]string, error) {
	i := 1
	if i < len(tokens) && (tokens[i] == "UNIQUE" || tokens[i] == "FULLTEXT" || tokens[i] == "SPATIAL") {
		i++
	}
	if i < len(tokens) && tokens[i] == "INDEX" {
		return indexOnTable(tokens)
	}
	if i < len(tokens) && tokens[i] == "TEMPORARY" {
		i++
	}
	if i >= len(tokens) || tokens[i] != "TABLE" {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	i++
	if i+2 < len(tokens) && tokens[i] == "IF" && tokens[i+1] == "NOT" && tokens[i+2] == "EXISTS" {
		i += 3
	}
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return nil, fmt.Errorf("migration names a table without the poorter_ prefix")
	}
	names := []string{tokens[i]}
	for j := i + 1; j+1 < len(tokens); j++ {
		if tokens[j] == "LIKE" && isIdent(tokens[j+1]) {
			names = append(names, tokens[j+1])
		}
	}
	return names, nil
}

func dropTableNames(tokens []string) ([]string, error) {
	if len(tokens) >= 2 && tokens[1] == "INDEX" {
		return indexOnTable(tokens)
	}
	i := 1
	if i < len(tokens) && tokens[i] == "TEMPORARY" {
		i++
	}
	if i >= len(tokens) || tokens[i] != "TABLE" {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	i++
	if i+1 < len(tokens) && tokens[i] == "IF" && tokens[i+1] == "EXISTS" {
		i += 2
	}
	return identList(tokens[i:])
}

func alterTableNames(tokens []string) ([]string, error) {
	if len(tokens) < 3 || tokens[1] != "TABLE" || !isIdent(tokens[2]) {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	names := []string{tokens[2]}
	for i := 3; i+1 < len(tokens); i++ {
		if tokens[i] == "RENAME" {
			j := i + 1
			if j < len(tokens) && (tokens[j] == "TO" || tokens[j] == "AS") {
				j++
			}
			if j >= len(tokens) || !isIdent(tokens[j]) {
				return nil, fmt.Errorf("migration names a table without the poorter_ prefix")
			}
			names = append(names, tokens[j])
		}
	}
	return names, nil
}

func insertTableNames(tokens []string) ([]string, error) {
	i := 1
	for i < len(tokens) && (tokens[i] == "IGNORE" || tokens[i] == "DELAYED" || tokens[i] == "LOW_PRIORITY" || tokens[i] == "HIGH_PRIORITY" || tokens[i] == "OR") {
		i++
		if i < len(tokens) && (tokens[i] == "REPLACE" || tokens[i] == "IGNORE" || tokens[i] == "ABORT" || tokens[i] == "FAIL" || tokens[i] == "ROLLBACK") {
			i++
		}
	}
	if i < len(tokens) && tokens[i] == "INTO" {
		i++
	}
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	return []string{tokens[i]}, nil
}

func updateTableNames(tokens []string) ([]string, error) {
	i := 1
	for i < len(tokens) && (tokens[i] == "LOW_PRIORITY" || tokens[i] == "IGNORE") {
		i++
	}
	var names []string
	for i < len(tokens) && tokens[i] != "SET" {
		if tokens[i] == "," || tokens[i] == "JOIN" || tokens[i] == "INNER" || tokens[i] == "LEFT" || tokens[i] == "RIGHT" || tokens[i] == "OUTER" || tokens[i] == "CROSS" || tokens[i] == "STRAIGHT_JOIN" {
			i++
			continue
		}
		if tokens[i] == "ON" || tokens[i] == "USING" {
			break
		}
		if isIdent(tokens[i]) {
			// Skip alias after a table name: UPDATE t AS a / UPDATE t a
			names = append(names, tokens[i])
			i++
			if i < len(tokens) && tokens[i] == "AS" {
				i++
			}
			if i < len(tokens) && isIdent(tokens[i]) && tokens[i] != "SET" && tokens[i] != "JOIN" && tokens[i] != "INNER" && tokens[i] != "LEFT" && tokens[i] != "RIGHT" && tokens[i] != "OUTER" && tokens[i] != "CROSS" {
				i++
			}
			continue
		}
		i++
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	return names, nil
}

func deleteTableNames(tokens []string) ([]string, error) {
	i := 1
	if i < len(tokens) && tokens[i] == "FROM" {
		i++
	} else {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	var names []string
	for i < len(tokens) && tokens[i] != "WHERE" && tokens[i] != "USING" {
		if tokens[i] == "," {
			i++
			continue
		}
		if isIdent(tokens[i]) {
			names = append(names, tokens[i])
		}
		i++
	}
	if i < len(tokens) && tokens[i] == "USING" {
		more, err := identListUntil(tokens[i+1:], "WHERE")
		if err != nil {
			return nil, err
		}
		names = append(names, more...)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	return names, nil
}

func truncateTableNames(tokens []string) ([]string, error) {
	i := 1
	if i < len(tokens) && tokens[i] == "TABLE" {
		i++
	}
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	return []string{tokens[i]}, nil
}

func renameTableNames(tokens []string) ([]string, error) {
	if len(tokens) < 5 || tokens[1] != "TABLE" {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	var names []string
	i := 2
	for i < len(tokens) {
		if !isIdent(tokens[i]) {
			return nil, fmt.Errorf("migration names a table without the poorter_ prefix")
		}
		names = append(names, tokens[i])
		i++
		if i >= len(tokens) || tokens[i] != "TO" {
			return nil, fmt.Errorf("migration statement kind cannot be classified")
		}
		i++
		if i >= len(tokens) || !isIdent(tokens[i]) {
			return nil, fmt.Errorf("migration names a table without the poorter_ prefix")
		}
		names = append(names, tokens[i])
		i++
		if i < len(tokens) && tokens[i] == "," {
			i++
			continue
		}
		if i != len(tokens) {
			return nil, fmt.Errorf("migration statement kind cannot be classified")
		}
	}
	return names, nil
}

func indexOnTable(tokens []string) ([]string, error) {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "ON" && isIdent(tokens[i+1]) {
			return []string{tokens[i+1]}, nil
		}
	}
	return nil, fmt.Errorf("migration statement kind cannot be classified")
}

func identList(tokens []string) ([]string, error) {
	return identListUntil(tokens, "")
}

func identListUntil(tokens []string, stop string) ([]string, error) {
	var names []string
	for _, tok := range tokens {
		if stop != "" && tok == stop {
			break
		}
		if tok == "," {
			continue
		}
		if !isIdent(tok) {
			break
		}
		names = append(names, tok)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("migration statement kind cannot be classified")
	}
	return names, nil
}

func isIdent(tok string) bool {
	if tok == "" {
		return false
	}
	switch tok {
	case ",", "(", ")", ".", "SET", "WHERE", "FROM", "INTO", "TABLE", "TO", "AS", "ON", "JOIN", "USING":
		return false
	}
	for _, r := range tok {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			continue
		}
		return false
	}
	return true
}

func sqlTokens(stmt string) []string {
	var tokens []string
	var b strings.Builder
	flush := func() {
		if b.Len() == 0 {
			return
		}
		tokens = append(tokens, strings.ToUpper(b.String()))
		b.Reset()
	}
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		switch c {
		case '\'', '"', '`':
			flush()
			quote := c
			i++
			var ident strings.Builder
			for i < len(stmt) {
				if stmt[i] == quote {
					if i+1 < len(stmt) && stmt[i+1] == quote {
						ident.WriteByte(stmt[i])
						i += 2
						continue
					}
					break
				}
				ident.WriteByte(stmt[i])
				i++
			}
			if quote == '`' || quote == '"' {
				tokens = append(tokens, strings.ToUpper(ident.String()))
			}
		case ',', '(', ')', '.':
			flush()
			tokens = append(tokens, string(c))
		case ' ', '\n', '\t', '\r':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return tokens
}

func stripSQLComments(sql string) string {
	var b strings.Builder
	for i := 0; i < len(sql); i++ {
		if sql[i] == '\'' || sql[i] == '"' || sql[i] == '`' {
			quote := sql[i]
			b.WriteByte(sql[i])
			i++
			for i < len(sql) {
				b.WriteByte(sql[i])
				if sql[i] == quote {
					if i+1 < len(sql) && sql[i+1] == quote {
						b.WriteByte(sql[i+1])
						i += 2
						continue
					}
					break
				}
				i++
			}
			continue
		}
		if i+1 < len(sql) && sql[i] == '-' && sql[i+1] == '-' {
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			if i < len(sql) {
				b.WriteByte('\n')
			}
			continue
		}
		if i+1 < len(sql) && sql[i] == '/' && sql[i+1] == '*' {
			i += 2
			for i+1 < len(sql) && (sql[i] != '*' || sql[i+1] != '/') {
				i++
			}
			i++
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(sql[i])
	}
	return b.String()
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
			if retryableAddColumn(stmt, err) {
				continue
			}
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
			if retryableAddColumn(stmt, err) {
				continue
			}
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

func retryableAddColumn(stmt string, err error) bool {
	if err == nil {
		return false
	}
	upper := strings.ToUpper(strings.Join(strings.Fields(stripSQLComments(stmt)), " "))
	if !strings.HasPrefix(upper, "ALTER TABLE ") || !strings.Contains(upper, " ADD COLUMN ") {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate column")
}

func splitSQL(script string) []string {
	cleaned := stripSQLComments(script)
	var stmts []string
	for _, part := range strings.Split(cleaned, ";") {
		stmt := strings.TrimSpace(part)
		if stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}
