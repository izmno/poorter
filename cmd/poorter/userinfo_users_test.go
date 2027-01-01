package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestUserProfilesLookupReadsStore(t *testing.T) {
	st, err := store.Open(context.Background(), store.DriverSQLite, filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateOperatorUser(context.Background(), "stored@example.com", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	got, err := userProfiles{db: st}.LookupUser(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != user.DisplayName || got.Email != "stored@example.com" || got.EmailVerified {
		t.Fatalf("profile = %+v", got)
	}
	missing, err := userProfiles{db: st}.LookupUser(context.Background(), "missing")
	if err != nil {
		t.Fatal(err)
	}
	if missing.Name != "" || missing.Email != "" {
		t.Fatalf("missing profile = %+v", missing)
	}
}
