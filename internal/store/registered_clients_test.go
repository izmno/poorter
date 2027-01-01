package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRegisteredClientStoredWithoutPlaintextSecrets(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			plainSecret := "plain-client-secret-value"
			plainToken := "plain-registration-access-token"
			rec := RegisteredClient{
				ID:                          "dcr-client-1",
				Name:                        "Example",
				ApplicationType:             "native",
				RedirectURIs:                []string{"http://127.0.0.1/callback"},
				GrantTypes:                  []string{"authorization_code", "refresh_token"},
				ResponseTypes:               []string{"code"},
				TokenEndpointAuthMethod:     "none",
				IssuedAt:                    now,
				LastUsedAt:                  now,
				ClientSecretHash:            HashRegisteredSecret(plainSecret),
				RegistrationAccessTokenHash: HashRegisteredSecret(plainToken),
			}
			if err := st.InsertRegisteredClient(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			listed, err := st.ListRegisteredClients(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("registered clients = %d, want 1", len(listed))
			}
			got := listed[0]
			if got.ClientSecretHash == plainSecret || strings.Contains(got.ClientSecretHash, plainSecret) {
				t.Fatal("stored record contains the plaintext client secret")
			}
			if got.RegistrationAccessTokenHash == plainToken || strings.Contains(got.RegistrationAccessTokenHash, plainToken) {
				t.Fatal("stored record contains the plaintext registration access token")
			}
			if got.ClientSecretHash != HashRegisteredSecret(plainSecret) {
				t.Fatalf("secret hash = %q", got.ClientSecretHash)
			}
			if got.RegistrationAccessTokenHash != HashRegisteredSecret(plainToken) {
				t.Fatalf("token hash = %q", got.RegistrationAccessTokenHash)
			}
		})
	}
}

func TestRegisteredClientLookupTouchAndExpiryDelete(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			issued := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := st.InsertRegisteredClient(context.Background(), RegisteredClient{
				ID:                      "live-client",
				RedirectURIs:            []string{"http://127.0.0.1/callback"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
				TokenEndpointAuthMethod: "none",
				IssuedAt:                issued,
				LastUsedAt:              issued,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.InsertRegisteredClient(context.Background(), RegisteredClient{
				ID:                      "expired-client",
				RedirectURIs:            []string{"http://127.0.0.1/callback"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
				TokenEndpointAuthMethod: "none",
				IssuedAt:                issued,
				LastUsedAt:              issued,
			}); err != nil {
				t.Fatal(err)
			}
			used := issued.Add(2 * time.Hour)
			if err := st.TouchRegisteredClient(context.Background(), "live-client", used); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetRegisteredClient(context.Background(), "live-client")
			if err != nil {
				t.Fatal(err)
			}
			if !got.LastUsedAt.Equal(used) {
				t.Fatalf("last_used_at = %v, want %v", got.LastUsedAt, used)
			}
			n, err := st.DeleteExpiredRegisteredClients(context.Background(), issued.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Fatalf("deleted = %d, want 1", n)
			}
			if _, err := st.GetRegisteredClient(context.Background(), "expired-client"); err != ErrRegisteredClientNotFound {
				t.Fatalf("expired client err = %v", err)
			}
			if _, err := st.GetRegisteredClient(context.Background(), "live-client"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
