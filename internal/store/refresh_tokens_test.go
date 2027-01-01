package store

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRefreshTokenMigrationCreatesPrefixedTable(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, err := Open(context.Background(), tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if _, err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			tables, err := st.Tables(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, name := range tables {
				if name == "poorter_refresh_tokens" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_refresh_tokens was not created")
			}
		})
	}
}

func TestRotateRefreshTokenIsAtomicAndDetectsReuse(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, err := Open(context.Background(), tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if _, err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
			first := RefreshToken{
				TokenHash:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				GrantID:        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				ClientID:       "web-app",
				Subject:        "user-1",
				Scope:          "openid offline_access",
				Resource:       "[]",
				Nonce:          "n-1",
				GrantCreatedAt: now,
				IssuedAt:       now,
			}
			if err := st.InsertRefreshToken(context.Background(), first); err != nil {
				t.Fatal(err)
			}
			if err := st.InsertAccessToken(context.Background(), AccessToken{
				JTI:       "jti-1",
				CodeHash:  first.GrantID,
				ExpiresAt: now.Add(10 * time.Minute),
			}); err != nil {
				t.Fatal(err)
			}

			next := RefreshToken{TokenHash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Scope: first.Scope}
			got, err := st.RotateRefreshToken(context.Background(), first.TokenHash, first.ClientID, next, now.Add(time.Minute), 14*24*time.Hour, 90*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if got.ClientID != first.ClientID {
				t.Fatalf("rotated = %+v", got)
			}

			if _, err := st.RotateRefreshToken(context.Background(), first.TokenHash, first.ClientID, RefreshToken{
				TokenHash: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
				Scope:     first.Scope,
			}, now.Add(2*time.Minute), 14*24*time.Hour, 90*24*time.Hour); err != ErrRefreshTokenReuse {
				t.Fatalf("reuse err = %v", err)
			}
			listed, err := st.ListRefreshTokens(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 2 {
				t.Fatalf("tokens = %d", len(listed))
			}
			for _, rec := range listed {
				if rec.RevokedAt.IsZero() {
					t.Fatal("reuse did not revoke the grant")
				}
			}
			revoked, err := st.AccessTokenRevoked(context.Background(), "jti-1")
			if err != nil {
				t.Fatal(err)
			}
			if !revoked {
				t.Fatal("reuse did not revoke the access token")
			}
		})
	}
}

func TestGetAccessTokenReturnsStoredRecord(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, err := Open(context.Background(), tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if _, err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
			if err := st.InsertAccessToken(context.Background(), AccessToken{
				JTI:       "jti-lookup",
				CodeHash:  "grant-lookup",
				ExpiresAt: now.Add(10 * time.Minute),
			}); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetAccessToken(context.Background(), "jti-lookup")
			if err != nil {
				t.Fatal(err)
			}
			if got.JTI != "jti-lookup" || got.CodeHash != "grant-lookup" || !got.RevokedAt.IsZero() {
				t.Fatalf("got = %+v", got)
			}
			if _, err := st.GetAccessToken(context.Background(), "missing"); err != ErrAccessTokenNotFound {
				t.Fatalf("missing err = %v", err)
			}
		})
	}
}

func TestRotateRefreshTokenConcurrentAtMostOnce(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, err := Open(context.Background(), tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if _, err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)
			first := RefreshToken{
				TokenHash:      "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
				GrantID:        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
				ClientID:       "web-app",
				Subject:        "user-1",
				Scope:          "openid offline_access",
				Resource:       "[]",
				Nonce:          "n-1",
				GrantCreatedAt: now,
				IssuedAt:       now,
			}
			if err := st.InsertRefreshToken(context.Background(), first); err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			errs := make([]error, 2)
			hashes := []string{
				"1111111111111111111111111111111111111111111111111111111111111111",
				"2222222222222222222222222222222222222222222222222222222222222222",
			}
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, errs[i] = st.RotateRefreshToken(context.Background(), first.TokenHash, first.ClientID, RefreshToken{
						TokenHash: hashes[i],
						Scope:     first.Scope,
					}, now.Add(time.Second), 14*24*time.Hour, 90*24*time.Hour)
				}(i)
			}
			wg.Wait()
			ok := 0
			for _, err := range errs {
				if err == nil {
					ok++
				}
			}
			if ok > 1 {
				t.Fatalf("successful rotations = %d", ok)
			}
			listed, err := st.ListRefreshTokens(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			reuse := false
			for _, err := range errs {
				if err == ErrRefreshTokenReuse {
					reuse = true
				}
			}
			if reuse {
				for _, rec := range listed {
					if rec.RevokedAt.IsZero() {
						t.Fatal("concurrent reuse left an active refresh token")
					}
				}
			}
		})
	}
}

func TestRotateAndRevokeRefreshGrantSerialize(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, err := Open(context.Background(), tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if _, err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
			first := RefreshToken{
				TokenHash:      "abababababababababababababababababababababababababababababababab",
				GrantID:        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
				ClientID:       "web-app",
				Subject:        "user-1",
				Scope:          "openid offline_access",
				Resource:       "[]",
				Nonce:          "n-1",
				GrantCreatedAt: now,
				IssuedAt:       now,
			}
			if err := st.InsertRefreshToken(context.Background(), first); err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = st.RotateRefreshToken(context.Background(), first.TokenHash, first.ClientID, RefreshToken{
					TokenHash: "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef",
					Scope:     first.Scope,
				}, now.Add(time.Second), 14*24*time.Hour, 90*24*time.Hour)
			}()
			go func() {
				defer wg.Done()
				_ = st.RevokeRefreshGrant(context.Background(), first.GrantID, now.Add(time.Second))
			}()
			wg.Wait()

			listed, err := st.ListRefreshTokens(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, rec := range listed {
				if rec.RevokedAt.IsZero() {
					t.Fatal("grant revocation missed a refresh token")
				}
			}
		})
	}
}
