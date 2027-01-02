package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ConsentFingerprint is the last consent a user gave for one CIMD client.
// Fingerprint is derived from that client's redirect URIs and key material.
type ConsentFingerprint struct {
	UserID      string
	ClientID    string
	Fingerprint string
	ConsentedAt time.Time
}

// ErrConsentFingerprintNotFound is returned when no last-consent fingerprint exists.
var ErrConsentFingerprintNotFound = errors.New("consent fingerprint not found")

const consentFingerprintColumns = `user_id, client_id, fingerprint, consented_at`

// HashClientID returns the stored key of a client identifier.
func HashClientID(clientID string) string {
	sum := sha256.Sum256([]byte(clientID))
	return hex.EncodeToString(sum[:])
}

// UpsertConsentFingerprint stores the fingerprint from the user's last consent
// for a CIMD client, replacing any previous value for that user and client.
func (s *SQLStore) UpsertConsentFingerprint(ctx context.Context, rec ConsentFingerprint) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if rec.UserID == "" || rec.ClientID == "" || rec.Fingerprint == "" {
		return fmt.Errorf("cannot store consent fingerprint")
	}
	stamp := formatAuthorizationCodeTime(rec.ConsentedAt)
	clientKey := HashClientID(rec.ClientID)
	var err error
	if s.driver == DriverMySQL {
		_, err = s.db.ExecContext(ctx, `INSERT INTO poorter_consent_fingerprints (user_id, client_key, client_id, fingerprint, consented_at)
			VALUES (?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), fingerprint = VALUES(fingerprint), consented_at = VALUES(consented_at)`,
			rec.UserID, clientKey, rec.ClientID, rec.Fingerprint, stamp)
	} else {
		_, err = s.db.ExecContext(ctx, `INSERT INTO poorter_consent_fingerprints (user_id, client_key, client_id, fingerprint, consented_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(user_id, client_key) DO UPDATE SET client_id = excluded.client_id, fingerprint = excluded.fingerprint, consented_at = excluded.consented_at`,
			rec.UserID, clientKey, rec.ClientID, rec.Fingerprint, stamp)
	}
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store consent fingerprint: %w", err), s.dsn)
	}
	return nil
}

// LookupConsentFingerprint returns the last stored fingerprint for a user and client.
func (s *SQLStore) LookupConsentFingerprint(ctx context.Context, userID, clientID string) (ConsentFingerprint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+consentFingerprintColumns+` FROM poorter_consent_fingerprints WHERE user_id = ? AND client_key = ?`, userID, HashClientID(clientID))
	rec, err := scanConsentFingerprint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ConsentFingerprint{}, ErrConsentFingerprintNotFound
	}
	if err != nil {
		return ConsentFingerprint{}, sanitizeError(err, s.dsn)
	}
	if rec.ClientID != clientID {
		return ConsentFingerprint{}, ErrConsentFingerprintNotFound
	}
	return rec, nil
}

// ListConsentFingerprints returns stored last-consent fingerprints.
func (s *SQLStore) ListConsentFingerprints(ctx context.Context) ([]ConsentFingerprint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+consentFingerprintColumns+` FROM poorter_consent_fingerprints`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []ConsentFingerprint
	for rows.Next() {
		rec, err := scanConsentFingerprint(rows)
		if err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return out, nil
}

func scanConsentFingerprint(row userScanner) (ConsentFingerprint, error) {
	var (
		rec  ConsentFingerprint
		when string
	)
	if err := row.Scan(&rec.UserID, &rec.ClientID, &rec.Fingerprint, &when); err != nil {
		return ConsentFingerprint{}, err
	}
	parsed, err := parseStoredTime(when)
	if err != nil {
		return ConsentFingerprint{}, err
	}
	rec.ConsentedAt = parsed
	return rec, nil
}
