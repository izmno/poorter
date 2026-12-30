package store

import (
	"context"
	"testing"
	"time"
)

func TestAuthorizationCodeMigrationCreatesPrefixedTable(t *testing.T) {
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
				if name == "poorter_authorization_codes" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_authorization_codes was not created")
			}
		})
	}
}

func TestConsumeAuthorizationCodeIsAtomicAndRevokesReplay(t *testing.T) {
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
			rec := AuthorizationCode{
				CodeHash:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				ClientID:      "web-app",
				RedirectURI:   "https://app.example.com/callback",
				CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				Resource:      "https://mcp.example.com/mcp",
				Scope:         "openid",
				Nonce:         "n-1",
				Subject:       "user-1",
				IssuedAt:      now,
				ExpiresAt:     now.Add(60 * time.Second),
			}
			if err := st.InsertAuthorizationCode(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			got, err := st.ConsumeAuthorizationCode(context.Background(), rec.CodeHash, now.Add(10*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if got.ClientID != rec.ClientID || got.Resource != rec.Resource {
				t.Fatalf("consumed = %+v", got)
			}
			if _, err := st.ConsumeAuthorizationCode(context.Background(), rec.CodeHash, now.Add(11*time.Second)); err != ErrAuthorizationCodeReplay {
				t.Fatalf("replay err = %v", err)
			}
			listed, err := st.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 || listed[0].RevokedAt.IsZero() {
				t.Fatal("replay did not revoke the stored code")
			}
		})
	}
}
