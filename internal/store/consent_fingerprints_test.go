package store

import (
	"context"
	"testing"
	"time"
)

func TestConsentFingerprintLinksUserClientAndValue(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
			rec := ConsentFingerprint{
				UserID:      "user-1",
				ClientID:    "https://client.example.com/oauth.json",
				Fingerprint: "abc123",
				ConsentedAt: now,
			}
			if err := st.UpsertConsentFingerprint(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			got, err := st.LookupConsentFingerprint(context.Background(), rec.UserID, rec.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			if got.UserID != rec.UserID || got.ClientID != rec.ClientID || got.Fingerprint != rec.Fingerprint {
				t.Fatalf("stored = %+v", got)
			}
			rec.Fingerprint = "def456"
			if err := st.UpsertConsentFingerprint(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			got, err = st.LookupConsentFingerprint(context.Background(), rec.UserID, rec.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Fingerprint != "def456" {
				t.Fatalf("updated fingerprint = %q", got.Fingerprint)
			}
		})
	}
}

func TestConsentFingerprintMigrationCreatesPrefixedTable(t *testing.T) {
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
				if name == "poorter_consent_fingerprints" {
					found = true
				}
			}
			if !found {
				t.Fatal("poorter_consent_fingerprints was not created")
			}
			applied, err := st.AppliedMigrations(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, version := range applied {
				if version == "0016_consent_fingerprints" {
					seen = true
				}
				if version == "0015_consent_fingerprints" {
					t.Fatal("fingerprint migration used reserved version 0015")
				}
			}
			if !seen {
				t.Fatal("0016_consent_fingerprints was not applied")
			}
		})
	}
}
