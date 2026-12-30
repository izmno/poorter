package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/izmno/poorter/internal/store"
)

func runMigrate(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "migrate: unexpected argument")
		return 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "migrate: missing --config")
		return 1
	}
	cfg, err := LoadConfig(*configPath, lookup)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if cfg.Store.Driver == "" {
		_, _ = fmt.Fprintln(stderr, "migrate: missing required key \"store.driver\"")
		return 1
	}
	if cfg.Store.DSNEnv == "" || cfg.Store.DSN == "" {
		_, _ = fmt.Fprintln(stderr, "migrate: missing required key \"store.dsn_env\"")
		return 1
	}

	ctx := context.Background()
	db, err := store.Open(ctx, cfg.Store.Driver, cfg.Store.DSN)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "migrate: "+err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()

	applied, err := db.Migrate(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "migrate: "+err.Error())
		return 1
	}
	if applied == 0 {
		_, _ = fmt.Fprintln(stdout, "no pending migrations")
		return 0
	}
	_, _ = fmt.Fprintln(stdout, formatApplied(applied))
	return 0
}

func formatApplied(n int) string {
	if n == 1 {
		return "applied 1 migration"
	}
	return fmt.Sprintf("applied %d migrations", n)
}
