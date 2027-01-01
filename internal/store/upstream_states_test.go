package store

import (
	"context"
	"testing"
	"time"
)

func TestUpstreamStateMigrationCreatesPrefixedTable(t *testing.T) {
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
				if name == "poorter_upstream_states" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_upstream_states was not created")
			}
		})
	}
}

func TestConsumeUpstreamStateIsAtomic(t *testing.T) {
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
			rec := UpstreamState{
				StateHash:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Connector:     "corp",
				CookieHash:    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				PKCEVerifier:  "verifier",
				Nonce:         "nonce",
				ClientID:      "web-app",
				RedirectURI:   "https://app.example.com/callback",
				CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				Resource:      "[]",
				Scope:         "openid",
				PreApproved:   true,
				CreatedAt:     now,
				ExpiresAt:     now.Add(10 * time.Minute),
			}
			if err := st.InsertUpstreamState(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			got, err := st.ConsumeUpstreamState(context.Background(), rec.StateHash, now.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if got.Connector != "corp" || !got.PreApproved {
				t.Fatalf("consumed = %+v", got)
			}
			if _, err := st.ConsumeUpstreamState(context.Background(), rec.StateHash, now.Add(2*time.Minute)); err != ErrUpstreamStateConsumed {
				t.Fatalf("replay err = %v", err)
			}
		})
	}
}
