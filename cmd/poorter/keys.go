package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/store"
)

func runKeys(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "keys: missing command")
		return 1
	}
	switch args[0] {
	case "generate":
		return runKeysGenerate(args[1:], stdout, stderr, lookup)
	case "rotate":
		return runKeysRotate(args[1:], stdout, stderr, lookup)
	default:
		_, _ = fmt.Fprintln(stderr, "keys: unknown command")
		return 1
	}
}

func runKeysGenerate(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	return runKeysCommand("generate", args, stdout, stderr, lookup, func(ctx context.Context, db *store.SQLStore, masterKey []byte, algorithm string) (string, string, bool, error) {
		kid, alg, err := keys.Generate(ctx, db, masterKey, algorithm)
		return kid, alg, false, err
	}, "created signing key %s (%s)")
}

func runKeysRotate(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	return runKeysCommand("rotate", args, stdout, stderr, lookup, func(ctx context.Context, db *store.SQLStore, masterKey []byte, algorithm string) (string, string, bool, error) {
		return keys.Rotate(ctx, db, masterKey, algorithm)
	}, "")
}

func runKeysCommand(name string, args []string, stdout, stderr io.Writer, lookup envLookup, op func(context.Context, *store.SQLStore, []byte, string) (string, string, bool, error), success string) int {
	fs := flag.NewFlagSet("keys "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "keys %s: unexpected argument\n", name)
		return 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintf(stderr, "keys %s: missing --config\n", name)
		return 1
	}
	cfg, err := LoadConfig(*configPath, lookup)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if cfg.Store.Driver == "" {
		_, _ = fmt.Fprintf(stderr, "keys %s: missing required key \"store.driver\"\n", name)
		return 1
	}
	if cfg.Store.DSNEnv == "" || cfg.Store.DSN == "" {
		_, _ = fmt.Fprintf(stderr, "keys %s: missing required key \"store.dsn_env\"\n", name)
		return 1
	}

	masterKey, err := keys.ParseMasterKey(cfg.Keys.MasterKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "environment variable %q is not a valid master key\n", cfg.Keys.MasterKeyEnv)
		return 1
	}
	defer keys.Zero(masterKey)

	ctx := context.Background()
	db, err := store.Open(ctx, cfg.Store.Driver, cfg.Store.DSN)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "keys %s: %s\n", name, err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()

	kid, alg, promoted, err := op(ctx, db, masterKey, cfg.Keys.Algorithm)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "keys %s: %s\n", name, err.Error())
		return 1
	}
	if name == "rotate" {
		if promoted {
			_, _ = fmt.Fprintf(stdout, "activated signing key %s (%s)\n", kid, alg)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "created next signing key %s (%s)\n", kid, alg)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, success+"\n", kid, alg)
	return 0
}
