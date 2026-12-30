package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func syscallUmask(mask int) int {
	return syscall.Umask(mask)
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %o, want 0600", path, info.Mode().Perm())
	}
}

func TestOpenSQLiteAndMySQL(t *testing.T) {
	ctx := context.Background()
	sqliteDSN := filepath.Join(t.TempDir(), "poorter.db")
	sqliteStore, err := Open(ctx, DriverSQLite, sqliteDSN)
	if err != nil {
		t.Fatalf("sqlite open: %v", err)
	}
	t.Cleanup(func() { _ = sqliteStore.Close() })
	if sqliteStore.Driver() != DriverSQLite {
		t.Fatalf("driver = %q", sqliteStore.Driver())
	}

	mysqlDSN := newMySQLDatabase(t)
	mysqlStore, err := Open(ctx, DriverMySQL, mysqlDSN)
	if err != nil {
		t.Fatalf("mysql open: %v", err)
	}
	t.Cleanup(func() { _ = mysqlStore.Close() })
	if mysqlStore.Driver() != DriverMySQL {
		t.Fatalf("driver = %q", mysqlStore.Driver())
	}
}

func TestOpenUnknownDriverNamesSetting(t *testing.T) {
	_, err := Open(context.Background(), "postgres", "unused")
	if err == nil {
		t.Fatal("postgres was accepted")
	}
	if !strings.Contains(err.Error(), "store.driver") {
		t.Fatalf("error = %v, want store.driver", err)
	}
}

func TestOpenErrorOmitsPasswordAndDSN(t *testing.T) {
	dsn := "poorter:db-secret-pw@tcp(127.0.0.1:1)/poorter"
	_, err := Open(context.Background(), DriverMySQL, dsn)
	if err == nil {
		t.Fatal("expected unreachable database to fail")
	}
	if strings.Contains(err.Error(), "db-secret-pw") {
		t.Fatal("error contained the database password")
	}
	if strings.Contains(err.Error(), dsn) {
		t.Fatal("error contained the DSN")
	}
}

func TestRedactSecrets(t *testing.T) {
	dsn := "poorter:db-secret-pw@tcp(127.0.0.1:3306)/poorter"
	got := redactSecrets("dial failed for "+dsn+" while opening poorter", dsn)
	if strings.Contains(got, "db-secret-pw") || strings.Contains(got, dsn) {
		t.Fatalf("redacted = %q", got)
	}
	if !strings.Contains(got, "while opening poorter") {
		t.Fatalf("redaction mangled unrelated text: %q", got)
	}

	same := "app:poorter@tcp(127.0.0.1:3306)/poorter"
	got = redactSecrets("cannot reach database poorter using "+same, same)
	if strings.Contains(got, same) {
		t.Fatalf("DSN was not redacted: %q", got)
	}
	if !strings.Contains(got, "cannot reach database poorter") {
		t.Fatalf("password redaction mangled unrelated text: %q", got)
	}
}

func TestMySQLDSNRequiresVerifiedTLS(t *testing.T) {
	remote := "poorter:db-secret-pw@tcp(db.example.com:3306)/poorter"
	got, err := prepareMySQLDSN(remote)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "poorter_tls=db.example.com") {
		t.Fatalf("prepared DSN missing verified TLS option")
	}

	for _, dsn := range []string{
		remote + "?tls=false",
		remote + "?tls=true",
		remote + "?tls=skip-verify",
		remote + "?ssl=false",
	} {
		if _, err := prepareMySQLDSN(dsn); err == nil {
			t.Fatalf("DSN with insecure TLS was accepted")
		} else if strings.Contains(err.Error(), "db-secret-pw") || strings.Contains(err.Error(), dsn) {
			t.Fatal("TLS refusal contained the DSN or password")
		}
	}

	local := "poorter:poorter@tcp(127.0.0.1:3306)/poorter"
	got, err = prepareMySQLDSN(local)
	if err != nil {
		t.Fatal(err)
	}
	if got != local {
		t.Fatalf("loopback DSN was rewritten")
	}
	if _, err := prepareMySQLDSN(local + "?tls=false"); err != nil {
		t.Fatalf("loopback plaintext was refused: %v", err)
	}
	unixDSN := "poorter:poorter@unix(/tmp/mysql.sock)/poorter"
	got, err = prepareMySQLDSN(unixDSN)
	if err != nil {
		t.Fatalf("unix socket DSN was refused: %v", err)
	}
	if got != unixDSN {
		t.Fatalf("unix socket DSN was rewritten")
	}
	target, err := parseMySQLTarget(unixDSN)
	if err != nil {
		t.Fatal(err)
	}
	if !target.local || target.host != "/tmp/mysql.sock" || target.dbName != "poorter" {
		t.Fatalf("unix target = %+v", target)
	}

	legacy := "poorter:db-secret-pw@tcp(db.example.com:3306)"
	if _, err := prepareMySQLDSN(legacy); err == nil {
		t.Fatal("legacy remote DSN without /dbname was accepted")
	} else if strings.Contains(err.Error(), "db-secret-pw") || strings.Contains(err.Error(), legacy) {
		t.Fatal("legacy DSN refusal contained the DSN or password")
	}
}

func TestSQLiteDatabaseFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mode.db")
	old := syscallUmask(0)
	defer syscallUmask(old)

	st, err := Open(context.Background(), DriverSQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, path)
	for _, sidecar := range []string{path + "-journal", path + "-wal", path + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			assertMode0600(t, sidecar)
		}
	}
}

func TestShippedMigrationsUsePoorterPrefix(t *testing.T) {
	for _, driver := range []string{DriverSQLite, DriverMySQL} {
		migrations, err := shippedMigrations(driver)
		if err != nil {
			t.Fatal(err)
		}
		if len(migrations) == 0 {
			t.Fatalf("%s ships no migrations", driver)
		}
		for _, migration := range migrations {
			if err := validateMigration(driver, migration); err != nil {
				t.Fatalf("%s %s: %v", driver, migration.Version, err)
			}
		}
	}
}

func TestMigrationRejectsUnprefixedTables(t *testing.T) {
	cases := []string{
		`CREATE TABLE orders (id INTEGER)`,
		`CREATE TEMPORARY TABLE orders (id INTEGER)`,
		`DROP TABLE orders`,
		`ALTER TABLE orders ADD COLUMN sku TEXT`,
		`ALTER TABLE poorter_ok RENAME TO orders`,
		`INSERT INTO orders (id) VALUES (1)`,
		`INSERT IGNORE INTO orders (id) VALUES (1)`,
		`INSERT DELAYED INTO orders (id) VALUES (1)`,
		`UPDATE orders SET sku = 'a'`,
		`UPDATE poorter_ok, orders SET poorter_ok.sku = orders.sku`,
		`DELETE FROM orders`,
		`CREATE INDEX orders_sku ON orders (sku)`,
		`RENAME TABLE orders TO archive`,
		`TRUNCATE TABLE orders`,
		"/* hide */ INSERT INTO orders (id) VALUES (1)",
		"-- hide\nINSERT INTO orders (id) VALUES (1)",
		`SELECT * FROM poorter_schema_migrations`,
	}
	for _, sql := range cases {
		err := validateMigration(DriverSQLite, Migration{Version: "bad", SQL: sql})
		if err == nil {
			t.Errorf("unprefixed statement was accepted: %s", sql)
		}
	}
	if err := validateMigration(DriverSQLite, Migration{Version: "ok", SQL: `INSERT INTO poorter_schema_migrations (version, applied_at) VALUES ('x', 'y')`}); err != nil {
		t.Fatalf("prefixed insert was refused: %v", err)
	}
}

func TestMySQLMigrationMustBeOneIdempotentStatement(t *testing.T) {
	err := validateMigration(DriverMySQL, Migration{
		Version: "multi",
		SQL:     "CREATE TABLE IF NOT EXISTS poorter_a (id INTEGER);\nCREATE TABLE IF NOT EXISTS poorter_b (id INTEGER);",
	})
	if err == nil {
		t.Fatal("multi-statement MySQL migration was accepted")
	}
	err = validateMigration(DriverMySQL, Migration{
		Version: "create",
		SQL:     "CREATE TABLE poorter_a (id INTEGER);",
	})
	if err == nil {
		t.Fatal("non-idempotent MySQL CREATE TABLE was accepted")
	}
	if err := validateMigration(DriverMySQL, Migration{
		Version: "ok",
		SQL:     "CREATE TABLE IF NOT EXISTS poorter_a (id INTEGER);",
	}); err != nil {
		t.Fatalf("idempotent MySQL migration was refused: %v", err)
	}
}

func TestStoreSuiteSQLite(t *testing.T) {
	runStoreSuite(t, DriverSQLite, filepath.Join(t.TempDir(), "suite.db"))
}

func TestStoreSuiteMySQL(t *testing.T) {
	runStoreSuite(t, DriverMySQL, newMySQLDatabase(t))
}

func runStoreSuite(t *testing.T, driver, dsn string) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, driver, dsn)
	if err != nil {
		t.Fatalf("open %s: %v", driver, err)
	}
	t.Cleanup(func() { _ = st.Close() })

	applied, err := st.Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate %s: %v", driver, err)
	}
	if applied < 1 {
		t.Fatalf("applied = %d, want at least 1", applied)
	}

	tables, err := st.Tables(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) == 0 {
		t.Fatal("migrate created no tables")
	}
	foundMigrations := false
	for _, name := range tables {
		if !strings.HasPrefix(name, "poorter_") {
			t.Errorf("table %q does not start with poorter_", name)
		}
		if name == "poorter_schema_migrations" {
			foundMigrations = true
		}
	}
	if !foundMigrations {
		t.Fatal("poorter_schema_migrations is missing")
	}

	before, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again, err := st.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again != 0 {
		t.Fatalf("second migrate applied %d", again)
	}
	after, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(before, ",") != strings.Join(after, ",") {
		t.Fatalf("migration rows changed: %v vs %v", before, after)
	}

	if err := seedForeignTable(t, driver, dsn); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	count, err := foreignRowCount(t, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("orders rows = %d, want 3", count)
	}
}

func TestFailedMigrationIsNotRecorded(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			st, err := Open(ctx, tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })

			failingSQL := `
CREATE TABLE poorter_halfway (id INTEGER);
INSERT INTO poorter_missing_table (id) VALUES (1);
`
			if tc.driver == DriverMySQL {
				failingSQL = `CREATE TABLE IF NOT EXISTS poorter_halfway (`
			}
			failing := []Migration{
				{
					Version: "0001_halfway",
					SQL:     failingSQL,
				},
			}
			_, err = st.migrate(ctx, failing)
			if err == nil {
				t.Fatal("expected failing migration to fail")
			}
			versions, listErr := st.AppliedMigrations(ctx)
			if listErr == nil {
				for _, version := range versions {
					if version == "0001_halfway" {
						t.Fatal("failed migration was recorded as applied")
					}
				}
			}

			fixed := []Migration{
				{
					Version: "0001_halfway",
					SQL:     `CREATE TABLE IF NOT EXISTS poorter_halfway (id INTEGER);`,
				},
			}
			applied, err := st.migrate(ctx, fixed)
			if err != nil {
				t.Fatalf("retry: %v", err)
			}
			if applied != 1 {
				t.Fatalf("retry applied %d, want 1", applied)
			}
			versions, err = st.AppliedMigrations(ctx)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, version := range versions {
				if version == "0001_halfway" {
					found = true
				}
			}
			if !found {
				t.Fatal("retried migration was not recorded")
			}
		})
	}
}

func TestConcurrentMigrateAppliesOnce(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			ctx := context.Background()
			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					st, err := Open(ctx, tc.driver, tc.dsn)
					if err != nil {
						errs <- err
						return
					}
					defer func() { _ = st.Close() }()
					_, err = st.Migrate(ctx)
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("concurrent migrate: %v", err)
				}
			}

			st, err := Open(ctx, tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			versions, err := st.AppliedMigrations(ctx)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]int{}
			for _, version := range versions {
				seen[version]++
				if seen[version] != 1 {
					t.Fatalf("migration %s recorded %d times", version, seen[version])
				}
			}
			if len(versions) == 0 {
				t.Fatal("no migrations recorded")
			}
			tables, err := st.Tables(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range tables {
				if !strings.HasPrefix(name, "poorter_") {
					t.Errorf("table %q does not start with poorter_", name)
				}
			}
		})
	}
}

type suiteTarget struct {
	driver string
	dsn    string
}

func suiteTargets(t *testing.T) []suiteTarget {
	t.Helper()
	return []suiteTarget{
		{driver: DriverSQLite, dsn: filepath.Join(t.TempDir(), "target.db")},
		{driver: DriverMySQL, dsn: newMySQLDatabase(t)},
	}
}

func seedForeignTable(t *testing.T, driver, dsn string) error {
	t.Helper()
	db, err := openRaw(driver, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE orders (id INTEGER PRIMARY KEY, sku TEXT NOT NULL)`); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return err
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM orders`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := db.Exec(`INSERT INTO orders (id, sku) VALUES (?, ?), (?, ?), (?, ?)`, 1, "a", 2, "b", 3, "c"); err != nil {
			return err
		}
	}
	return nil
}

func foreignRowCount(t *testing.T, driver, dsn string) (int, error) {
	t.Helper()
	db, err := openRaw(driver, dsn)
	if err != nil {
		return 0, err
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM orders`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func openRaw(driver, dsn string) (*sql.DB, error) {
	sqlDriver, sqlDSN, err := sqlOpenArgs(driver, dsn)
	if err != nil {
		return nil, err
	}
	return sql.Open(sqlDriver, sqlDSN)
}

func newMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := mysqlAdminDSN()
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	return mysqlDatabaseDSN(adminDSN, name)
}

func mysqlAdminDSN() string {
	if v := os.Getenv("POORTER_TEST_MYSQL_DSN"); v != "" {
		return v
	}
	return "poorter:poorter@tcp(127.0.0.1:3306)/"
}

func mysqlDatabaseDSN(adminDSN, name string) string {
	if i := strings.Index(adminDSN, "?"); i >= 0 {
		base, query := adminDSN[:i], adminDSN[i:]
		if strings.HasSuffix(base, "/") {
			return base + name + query
		}
		if slash := strings.LastIndex(base, "/"); slash >= 0 && strings.Contains(base[slash:], "/") {
			return base[:slash+1] + name + query
		}
		return base + "/" + name + query
	}
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	if slash := strings.LastIndex(adminDSN, "/"); slash >= 0 && !strings.Contains(adminDSN[slash:], ":") {
		return adminDSN[:slash+1] + name
	}
	return adminDSN + "/" + name
}
