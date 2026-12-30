package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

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
	got := redactSecrets("dial failed for "+dsn+" password db-secret-pw", dsn)
	if strings.Contains(got, "db-secret-pw") || strings.Contains(got, dsn) {
		t.Fatalf("redacted = %q", got)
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
			if err := validateMigration(migration); err != nil {
				t.Fatalf("%s %s: %v", driver, migration.Version, err)
			}
		}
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

			failing := []Migration{
				{
					Version: "0001_halfway",
					SQL: `
CREATE TABLE poorter_halfway (id INTEGER);
INSERT INTO poorter_missing_table (id) VALUES (1);
`,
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
