package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/store"
)

func TestUSR01AndUSR10UserCommands(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "user.db")
	cfg := writeMigrateConfig(t, "sqlite")
	env := []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}
	migrated := runBin(t, env, "migrate", "--config", cfg)
	if migrated.code != 0 {
		t.Fatalf("migrate exit %d, stderr %q", migrated.code, migrated.stderr)
	}

	created := runBin(t, env, "user", "create", "--config", cfg, "--email", "user@example.com")
	if created.code != 0 {
		t.Fatalf("create exit %d, stderr %q", created.code, created.stderr)
	}
	id := strings.TrimSpace(created.stdout)
	if id == "" {
		t.Fatal("create printed no user id")
	}

	invite := runBin(t, env, "user", "invite", "--config", cfg, "--email", "user@example.com")
	if invite.code != 0 {
		t.Fatalf("invite exit %d, stderr %q", invite.code, invite.stderr)
	}
	if invite.stdout != "invite created\n" {
		t.Fatalf("stdout = %q, want invite created", invite.stdout)
	}

	again := runBin(t, env, "user", "invite", "--config", cfg, "--email", "user@example.com")
	if again.code != 0 || again.stdout != "invite created\n" {
		t.Fatalf("second invite = %+v", again)
	}

	disabled := runBin(t, env, "user", "disable", "--config", cfg, "--id", id)
	if disabled.code != 0 {
		t.Fatalf("disable exit %d, stderr %q", disabled.code, disabled.stderr)
	}
	assertUserState(t, dsn, id, store.UserDisabled)

	createdAgain := runBin(t, env, "user", "create", "--config", cfg, "--email", "other@example.com")
	if createdAgain.code != 0 {
		t.Fatalf("second create exit %d, stderr %q", createdAgain.code, createdAgain.stderr)
	}
	otherID := strings.TrimSpace(createdAgain.stdout)
	byEmail := runBin(t, env, "user", "disable", "--config", cfg, "--email", "other@example.com")
	if byEmail.code != 0 {
		t.Fatalf("disable by email exit %d, stderr %q", byEmail.code, byEmail.stderr)
	}
	assertUserState(t, dsn, otherID, store.UserDisabled)
}

func assertUserState(t *testing.T, dsn, id, want string) {
	t.Helper()
	st, err := store.Open(context.Background(), store.DriverSQLite, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	user, err := st.GetUser(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if user.State != want {
		t.Fatalf("user %s state = %q, want %q", id, user.State, want)
	}
}

func TestUSR10InviteRequiresEmail(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "user.db")
	cfg := writeMigrateConfig(t, "sqlite")
	env := []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_STORE_DSN=" + dsn,
	}
	if got := runBin(t, env, "migrate", "--config", cfg); got.code != 0 {
		t.Fatalf("migrate exit %d", got.code)
	}
	got := runBin(t, env, "user", "invite", "--config", cfg)
	if got.code == 0 {
		t.Fatal("invite without email succeeded")
	}
	long := runBin(t, env, "user", "invite", "--config", cfg, "--email", strings.Repeat("a", 310)+"@example.com")
	if long.code == 0 {
		t.Fatal("long invite email was accepted")
	}
}
