package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/izmno/poorter/internal/store"
)

func runUser(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "user: missing command")
		return 1
	}
	switch args[0] {
	case "create":
		return runUserCreate(args[1:], stdout, stderr, lookup)
	case "invite":
		return runUserInvite(args[1:], stdout, stderr, lookup)
	case "disable":
		return runUserDisable(args[1:], stdout, stderr, lookup)
	default:
		_, _ = fmt.Fprintln(stderr, "user: unknown command")
		return 1
	}
}

func runUserCreate(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	email, cfg, code := parseUserEmailCommand("create", args, stderr, lookup, false)
	if code != 0 {
		return code
	}
	db, err := openUserStore(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "user: "+err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()
	user, err := db.CreateOperatorUser(context.Background(), email, time.Now().UTC())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "user: cannot create user")
		return 1
	}
	_, _ = fmt.Fprintln(stdout, user.ID)
	return 0
}

func runUserInvite(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	email, cfg, code := parseUserEmailCommand("invite", args, stderr, lookup, false)
	if code != 0 {
		return code
	}
	db, err := openUserStore(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "user: "+err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()
	if err := db.CreateInvite(context.Background(), email, time.Now().UTC()); err != nil {
		_, _ = fmt.Fprintln(stderr, "user: cannot create invite")
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "invite created")
	return 0
}

func runUserDisable(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	fs := flag.NewFlagSet("user disable", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	id := fs.String("id", "", "user id")
	email := fs.String("email", "", "user email")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "user disable: unexpected argument")
		return 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "user disable: missing --config")
		return 1
	}
	if strings.TrimSpace(*id) == "" && strings.TrimSpace(*email) == "" {
		_, _ = fmt.Fprintln(stderr, "user disable: missing --id or --email")
		return 1
	}
	if strings.TrimSpace(*id) != "" && strings.TrimSpace(*email) != "" {
		_, _ = fmt.Fprintln(stderr, "user disable: use either --id or --email")
		return 1
	}
	cfg, err := LoadConfig(*configPath, lookup)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	db, err := openUserStore(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "user: "+err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()
	now := time.Now().UTC()
	if strings.TrimSpace(*id) != "" {
		if err := db.DisableUser(context.Background(), strings.TrimSpace(*id), now); err != nil {
			_, _ = fmt.Fprintln(stderr, "user: cannot disable user")
			return 1
		}
		return 0
	}
	if _, err := db.DisableUsersByEmail(context.Background(), *email, now); err != nil {
		_, _ = fmt.Fprintln(stderr, "user: cannot disable user")
		return 1
	}
	return 0
}

func parseUserEmailCommand(name string, args []string, stderr io.Writer, lookup envLookup, _ bool) (string, *Config, int) {
	fs := flag.NewFlagSet("user "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	email := fs.String("email", "", "email address")
	if err := fs.Parse(args); err != nil {
		return "", nil, 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "user %s: unexpected argument\n", name)
		return "", nil, 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintf(stderr, "user %s: missing --config\n", name)
		return "", nil, 1
	}
	if strings.TrimSpace(*email) == "" {
		_, _ = fmt.Fprintf(stderr, "user %s: missing --email\n", name)
		return "", nil, 1
	}
	if utf8.RuneCountInString(store.NormalizeEmail(*email)) > 320 {
		_, _ = fmt.Fprintf(stderr, "user %s: email is too long\n", name)
		return "", nil, 1
	}
	cfg, err := LoadConfig(*configPath, lookup)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return "", nil, 1
	}
	return strings.TrimSpace(*email), cfg, 0
}

func openUserStore(cfg *Config) (*store.SQLStore, error) {
	if cfg.Store.Driver == "" {
		return nil, fmt.Errorf("missing required key \"store.driver\"")
	}
	if cfg.Store.DSNEnv == "" || cfg.Store.DSN == "" {
		return nil, fmt.Errorf("missing required key \"store.dsn_env\"")
	}
	db, err := store.Open(context.Background(), cfg.Store.Driver, cfg.Store.DSN)
	if err != nil {
		return nil, err
	}
	return db, nil
}
