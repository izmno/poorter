package main

import (
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

func TestMigrateAppliesShippedMigrations(t *testing.T) {
	for _, tc := range migrateTargets(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeMigrateConfig(t, tc.driver)
			got := runBin(t, []string{
				"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"POORTER_STORE_DSN=" + tc.dsn,
			}, "migrate", "--config", cfg)
			if got.code != 0 {
				t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
			}
			want, err := store.ShippedMigrations(tc.driver)
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(got.stdout) != formatApplied(len(want)) {
				t.Fatalf("stdout = %q, want %s", got.stdout, formatApplied(len(want)))
			}
		})
	}
}

func TestMigrateSecondRunIsIdempotent(t *testing.T) {
	for _, tc := range migrateTargets(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeMigrateConfig(t, tc.driver)
			env := []string{
				"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"POORTER_STORE_DSN=" + tc.dsn,
			}
			first := runBin(t, env, "migrate", "--config", cfg)
			if first.code != 0 {
				t.Fatalf("first run exit %d, stderr %q", first.code, first.stderr)
			}
			before := migrationRows(t, tc.driver, tc.dsn)
			second := runBin(t, env, "migrate", "--config", cfg)
			if second.code != 0 {
				t.Fatalf("second run exit %d, stderr %q", second.code, second.stderr)
			}
			if strings.TrimSpace(second.stdout) != "no pending migrations" {
				t.Fatalf("stdout = %q, want no pending migrations", second.stdout)
			}
			after := migrationRows(t, tc.driver, tc.dsn)
			if strings.Join(before, ",") != strings.Join(after, ",") {
				t.Fatalf("migration rows changed: %v vs %v", before, after)
			}
		})
	}
}

func TestMigrateUnknownDriverNamesSetting(t *testing.T) {
	path := writeFile(t, "postgres.yaml", "issuer: https://auth.example.com\nstore:\n  driver: postgres\n  dsn_env: POORTER_STORE_DSN\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=unused",
	}, "migrate", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "store.driver") {
		t.Fatalf("stderr = %q, want store.driver", got.stderr)
	}
}

func TestMigrateRefusesRemoteMySQLWithoutVerifiedTLS(t *testing.T) {
	path := writeMigrateConfig(t, "mysql")
	dsn := "poorter:db-secret-pw@tcp(db.example.com:3306)/poorter?tls=false"
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}, "migrate", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	combined := got.stdout + got.stderr
	if strings.Contains(combined, "db-secret-pw") || strings.Contains(combined, dsn) {
		t.Fatal("output contained the DSN or password")
	}
	if !strings.Contains(got.stderr, "TLS") {
		t.Fatalf("stderr = %q, want TLS refusal", got.stderr)
	}
}

func TestMigrateUnreachableDatabaseOmitsPassword(t *testing.T) {
	path := writeMigrateConfig(t, "mysql")
	dsn := "poorter:db-secret-pw@tcp(127.0.0.1:1)/poorter"
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}, "migrate", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	combined := got.stdout + got.stderr
	if strings.Contains(combined, "db-secret-pw") {
		t.Fatal("output contained the database password")
	}
	if strings.Contains(combined, dsn) {
		t.Fatal("output contained the DSN")
	}
	if strings.TrimSpace(got.stderr) == "" {
		t.Fatal("expected an error on stderr")
	}
}

func TestMigrateCreatesPrefixedTablesOnly(t *testing.T) {
	for _, tc := range migrateTargets(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeMigrateConfig(t, tc.driver)
			got := runBin(t, []string{
				"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"POORTER_STORE_DSN=" + tc.dsn,
			}, "migrate", "--config", cfg)
			if got.code != 0 {
				t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
			}
			tables := listTables(t, tc.driver, tc.dsn)
			if len(tables) == 0 {
				t.Fatal("no tables created")
			}
			found := false
			for _, name := range tables {
				if !strings.HasPrefix(name, "poorter_") {
					t.Errorf("table %q does not start with poorter_", name)
				}
				if name == "poorter_schema_migrations" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_schema_migrations is missing")
			}
		})
	}
}

func TestMigrateLeavesSharedTablesUntouched(t *testing.T) {
	dsn := newCLIMySQLDatabase(t)
	db := openCLI(t, "mysql", dsn)
	if _, err := db.Exec(`CREATE TABLE orders (id INTEGER PRIMARY KEY, sku TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO orders (id, sku) VALUES (?, ?), (?, ?), (?, ?)`, 1, "a", 2, "b", 3, "c"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	cfg := writeMigrateConfig(t, "mysql")
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}, "migrate", "--config", cfg)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}

	db = openCLI(t, "mysql", dsn)
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM orders`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("orders rows = %d, want 3", count)
	}
}

func TestMigrateConcurrentRunsApplyOnce(t *testing.T) {
	dsn := newCLIMySQLDatabase(t)
	cfg := writeMigrateConfig(t, "mysql")
	env := append(os.Environ(),
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN="+dsn,
	)

	var wg sync.WaitGroup
	results := make([]cmdResult, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(poorterBin, "migrate", "--config", cfg)
			cmd.Env = env
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				} else {
					code = 1
				}
			}
			results[i] = cmdResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
		}(i)
	}
	wg.Wait()
	for i, got := range results {
		if got.code != 0 {
			t.Fatalf("run %d exit %d, stderr %q", i, got.code, got.stderr)
		}
	}

	rows := migrationRows(t, "mysql", dsn)
	seen := map[string]int{}
	for _, version := range rows {
		seen[version]++
		if seen[version] != 1 {
			t.Fatalf("migration %s recorded %d times", version, seen[version])
		}
	}
	if len(rows) == 0 {
		t.Fatal("no migrations recorded")
	}
	tables := listTables(t, "mysql", dsn)
	for _, name := range tables {
		if !strings.HasPrefix(name, "poorter_") {
			t.Errorf("table %q does not start with poorter_", name)
		}
	}
}

func TestMigrateFailureIsNotRecorded(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "broken.db")
	db := openCLI(t, "sqlite", "file:"+dsn)
	if _, err := db.Exec(`CREATE TABLE poorter_schema_migrations (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	cfg := writeMigrateConfig(t, "sqlite")
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}, "migrate", "--config", cfg)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}

	db = openCLI(t, "sqlite", "file:"+dsn)
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = ? AND name = ?`, "table", "poorter_schema_migrations")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return
	}
	var version string
	err = db.QueryRow(`SELECT version FROM poorter_schema_migrations`).Scan(&version)
	if err == nil {
		t.Fatal("failed migration was recorded as applied")
	}
}

func TestCheckConfigStillAcceptsStoreSettings(t *testing.T) {
	path := writeFile(t, "poorter.yaml", validConfigYAML())
	got := runBin(t, []string{
		"POORTER_TEST_SECRET=s3cr3t-value",
		"POORTER_STORE_DSN=dsn-value",
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.TrimSpace(got.stdout) != "config ok" {
		t.Fatalf("stdout = %q, want config ok", got.stdout)
	}
}

func TestFormatApplied(t *testing.T) {
	if formatApplied(1) != "applied 1 migration" {
		t.Fatalf("singular = %q", formatApplied(1))
	}
	if formatApplied(2) != "applied 2 migrations" {
		t.Fatalf("plural = %q", formatApplied(2))
	}
}

type migrateTarget struct {
	name   string
	driver string
	dsn    string
}

func migrateTargets(t *testing.T) []migrateTarget {
	t.Helper()
	return []migrateTarget{
		{name: "sqlite", driver: "sqlite", dsn: filepath.Join(t.TempDir(), "cli.db")},
		{name: "mysql", driver: "mysql", dsn: newCLIMySQLDatabase(t)},
	}
}

func writeMigrateConfig(t *testing.T, driver string) string {
	t.Helper()
	return writeFile(t, "migrate.yaml", fmt.Sprintf("issuer: https://auth.example.com\nstore:\n  driver: %s\n  dsn_env: POORTER_STORE_DSN\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n", driver))
}

func newCLIMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("POORTER_TEST_MYSQL_DSN")
	if adminDSN == "" {
		adminDSN = "poorter:poorter@tcp(127.0.0.1:3306)/"
	}
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Ping(); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_cli_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	return strings.TrimRight(adminDSN, "/") + "/" + name
}

func openCLI(t *testing.T, driver, dsn string) *sql.DB {
	t.Helper()
	sqlDriver := driver
	sqlDSN := dsn
	if driver == "sqlite" && !strings.HasPrefix(dsn, "file:") {
		sqlDSN = "file:" + dsn
	}
	db, err := sql.Open(sqlDriver, sqlDSN)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func listTables(t *testing.T, driver, dsn string) []string {
	t.Helper()
	db := openCLI(t, driver, dsn)
	defer func() { _ = db.Close() }()
	var rows *sql.Rows
	var err error
	if driver == "sqlite" {
		rows, err = db.Query(`SELECT name FROM sqlite_master WHERE type = ? AND name NOT LIKE ? ORDER BY name`, "table", "sqlite_%")
	} else {
		rows, err = db.Query(`SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = ? ORDER BY table_name`, "BASE TABLE")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	return names
}

func migrationRows(t *testing.T, driver, dsn string) []string {
	t.Helper()
	db := openCLI(t, driver, dsn)
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT version FROM poorter_schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var versions []string
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, version)
	}
	return versions
}
