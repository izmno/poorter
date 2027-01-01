package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSessionStoredAsHashOnly(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			user, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			plain := "session-id-value-with-entropy"
			if err := st.InsertSession(context.Background(), Session{
				SessionHash: HashSessionID(plain),
				UserID:      user.ID,
				CreatedAt:   now,
				LastUsedAt:  now,
				AuthTime:    now,
			}); err != nil {
				t.Fatal(err)
			}
			listed, err := st.ListSessions(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("sessions = %d, want 1", len(listed))
			}
			if listed[0].SessionHash == plain || strings.Contains(listed[0].SessionHash, plain) {
				t.Fatal("stored session record contains the plaintext session id")
			}
			if listed[0].SessionHash != HashSessionID(plain) {
				t.Fatalf("hash = %q", listed[0].SessionHash)
			}
			got, err := st.GetSession(context.Background(), HashSessionID(plain))
			if err != nil {
				t.Fatal(err)
			}
			if got.UserID != user.ID {
				t.Fatalf("user = %q", got.UserID)
			}
		})
	}
}

func TestUseSessionHonoursIdleAndAbsoluteLifetimes(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			created := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			user, err := st.CreateOperatorUser(context.Background(), "user@example.com", created)
			if err != nil {
				t.Fatal(err)
			}
			idleHash := HashSessionID("idle-session")
			if err := st.InsertSession(context.Background(), Session{
				SessionHash: idleHash,
				UserID:      user.ID,
				CreatedAt:   created,
				LastUsedAt:  created,
				AuthTime:    created,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.UseSession(context.Background(), idleHash, created.Add(12*time.Hour+time.Minute), 12*time.Hour, 7*24*time.Hour); err != ErrSessionExpired {
				t.Fatalf("idle expiry err = %v", err)
			}

			absHash := HashSessionID("absolute-session")
			if err := st.InsertSession(context.Background(), Session{
				SessionHash: absHash,
				UserID:      user.ID,
				CreatedAt:   created,
				LastUsedAt:  created.Add(7*24*time.Hour + time.Hour - time.Minute),
				AuthTime:    created,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.UseSession(context.Background(), absHash, created.Add(7*24*time.Hour+time.Hour), 12*time.Hour, 7*24*time.Hour); err != ErrSessionExpired {
				t.Fatalf("absolute expiry err = %v", err)
			}

			liveHash := HashSessionID("live-session")
			if err := st.InsertSession(context.Background(), Session{
				SessionHash: liveHash,
				UserID:      user.ID,
				CreatedAt:   created,
				LastUsedAt:  created,
				AuthTime:    created,
			}); err != nil {
				t.Fatal(err)
			}
			used, err := st.UseSession(context.Background(), liveHash, created.Add(time.Hour), 12*time.Hour, 7*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if !used.LastUsedAt.Equal(created.Add(time.Hour)) {
				t.Fatalf("last used = %s", used.LastUsedAt)
			}
		})
	}
}

func TestUseSessionRejectsDisabledUser(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Now().UTC()
			user, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			hash := HashSessionID("disabled-session")
			if err := st.InsertSession(context.Background(), Session{
				SessionHash: hash,
				UserID:      user.ID,
				CreatedAt:   now,
				LastUsedAt:  now,
				AuthTime:    now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.DisableUser(context.Background(), user.ID, now); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetSession(context.Background(), hash)
			if err != nil {
				t.Fatal(err)
			}
			if got.RevokedAt.IsZero() {
				t.Fatal("DisableUser did not end the session")
			}
			if _, err := st.UseSession(context.Background(), hash, now, 12*time.Hour, 7*24*time.Hour); err == nil {
				t.Fatal("disabled user session was accepted")
			}
		})
	}
}

func TestUseSessionRejectsUnknownHash(t *testing.T) {
	st := migratedUserStore(t, DriverSQLite, t.TempDir()+"/unknown.db")
	if _, err := st.UseSession(context.Background(), HashSessionID("missing"), time.Now().UTC(), 12*time.Hour, 7*24*time.Hour); err != ErrSessionNotFound {
		t.Fatalf("err = %v", err)
	}
}
