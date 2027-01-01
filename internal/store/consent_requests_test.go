package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConsentRequestStoresDisplayedFingerprint(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			rec := sampleConsent("fingerprint-row", "csrf", now)
			rec.Fingerprint = "displayed-fingerprint"
			if err := st.InsertConsentRequest(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			got, err := st.LookupConsentRequest(context.Background(), rec.RequestHash)
			if err != nil {
				t.Fatal(err)
			}
			if got.Fingerprint != rec.Fingerprint {
				t.Fatalf("fingerprint = %q, want %q", got.Fingerprint, rec.Fingerprint)
			}
		})
	}
}

func TestConsentRequestStoredAsHashes(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			plainID := "consent-request-id-value"
			plainCSRF := "csrf-token-value"
			if err := st.InsertConsentRequest(context.Background(), sampleConsent(plainID, plainCSRF, now)); err != nil {
				t.Fatal(err)
			}
			listed, err := st.ListConsentRequests(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("requests = %d, want 1", len(listed))
			}
			if listed[0].RequestHash == plainID || strings.Contains(listed[0].RequestHash, plainID) {
				t.Fatal("stored request contains the plaintext id")
			}
			if listed[0].CSRFHash == plainCSRF || strings.Contains(listed[0].CSRFHash, plainCSRF) {
				t.Fatal("stored request contains the plaintext CSRF token")
			}
			if listed[0].RequestHash != HashConsentSecret(plainID) || listed[0].CSRFHash != HashConsentSecret(plainCSRF) {
				t.Fatal("stored hashes do not match")
			}
		})
	}
}

func TestConsumeConsentRequestIsSingleUse(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			plainID := "once-only-consent"
			if err := st.InsertConsentRequest(context.Background(), sampleConsent(plainID, "csrf", now)); err != nil {
				t.Fatal(err)
			}
			got, err := st.ConsumeConsentRequest(context.Background(), HashConsentSecret(plainID), now)
			if err != nil {
				t.Fatal(err)
			}
			if got.ClientID != "example-mcp" {
				t.Fatalf("client = %q", got.ClientID)
			}
			if _, err := st.ConsumeConsentRequest(context.Background(), HashConsentSecret(plainID), now); err != ErrConsentRequestDecided {
				t.Fatalf("second consume err = %v", err)
			}
		})
	}
}

func TestConsumeConsentRequestRefusesExpired(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			plainID := "expired-consent"
			if err := st.InsertConsentRequest(context.Background(), sampleConsent(plainID, "csrf", now)); err != nil {
				t.Fatal(err)
			}
			if _, err := st.ConsumeConsentRequest(context.Background(), HashConsentSecret(plainID), now.Add(10*time.Minute)); err != ErrConsentRequestExpired {
				t.Fatalf("expired consume err = %v", err)
			}
		})
	}
}

func TestConsumeConsentRequestConcurrentDecideOnce(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			plainID := "concurrent-consent"
			if err := st.InsertConsentRequest(context.Background(), sampleConsent(plainID, "csrf", now)); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := st.ConsumeConsentRequest(context.Background(), HashConsentSecret(plainID), now)
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			var ok, decided int
			for err := range errs {
				switch err {
				case nil:
					ok++
				case ErrConsentRequestDecided:
					decided++
				default:
					t.Fatalf("consume err = %v", err)
				}
			}
			if ok != 1 || decided != 1 {
				t.Fatalf("ok=%d decided=%d, want 1 and 1", ok, decided)
			}
		})
	}
}

func TestConsentRequestMigrationCreatesPrefixedTable(t *testing.T) {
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
				if name == "poorter_consent_requests" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_consent_requests was not created")
			}
		})
	}
}

func TestInsertConsentRequestCleansExpiredAndDecidedRows(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			expired := sampleConsent("expired-row", "csrf", now.Add(-11*time.Minute))
			expired.ExpiresAt = now.Add(-time.Minute)
			if err := st.InsertConsentRequest(context.Background(), expired); err != nil {
				t.Fatal(err)
			}
			decided := sampleConsent("decided-row", "csrf", now)
			if err := st.InsertConsentRequest(context.Background(), decided); err != nil {
				t.Fatal(err)
			}
			if _, err := st.ConsumeConsentRequest(context.Background(), decided.RequestHash, now); err != nil {
				t.Fatal(err)
			}
			live := sampleConsent("live-row", "csrf", now)
			if err := st.InsertConsentRequest(context.Background(), live); err != nil {
				t.Fatal(err)
			}
			listed, err := st.ListConsentRequests(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 || listed[0].RequestHash != live.RequestHash {
				t.Fatalf("remaining = %+v, want only the live request", listed)
			}
		})
	}
}

func sampleConsent(plainID, csrf string, now time.Time) ConsentRequest {
	return ConsentRequest{
		RequestHash:    HashConsentSecret(plainID),
		CSRFHash:       HashConsentSecret(csrf),
		SessionHash:    HashSessionID("session"),
		UserID:         "user-1",
		ClientID:       "example-mcp",
		ClientName:     "Example MCP",
		RedirectURI:    "https://app.example.com/callback",
		ClientState:    "xyz",
		HasClientState: true,
		CodeChallenge:  "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		Resource:       "https://mcp.example.com/mcp",
		Scope:          "openid profile",
		AuthTime:       now,
		CreatedAt:      now,
		ExpiresAt:      now.Add(10 * time.Minute),
	}
}
