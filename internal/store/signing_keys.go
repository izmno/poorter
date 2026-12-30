package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SigningKey is one stored signing key. PrivateKey is the encrypted value
// and must never be logged or printed.
type SigningKey struct {
	Kid        string
	Alg        string
	Signing    bool
	PublicKey  string
	PrivateKey string
}

// ErrSigningKeyExists is returned when a first signing key is already stored.
var ErrSigningKeyExists = errors.New("a signing key already exists")

// ListSigningKeys returns stored signing keys in creation order.
func (s *SQLStore) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kid, alg, signing, public_key, private_key FROM poorter_signing_keys ORDER BY created_at, kid`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var keys []SigningKey
	for rows.Next() {
		var (
			key     SigningKey
			signing int
		)
		if err := rows.Scan(&key.Kid, &key.Alg, &signing, &key.PublicKey, &key.PrivateKey); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		key.Signing = signing != 0
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return keys, nil
}

// CountSigningKeys returns how many signing keys are stored.
func (s *SQLStore) CountSigningKeys(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM poorter_signing_keys`).Scan(&count); err != nil {
		return 0, sanitizeError(err, s.dsn)
	}
	return count, nil
}

// InsertFirstSigningKey stores the first active signing key. Concurrent
// inserts of a first key fail with ErrSigningKeyExists.
func (s *SQLStore) InsertFirstSigningKey(ctx context.Context, key SigningKey) error {
	return s.insertSigningKey(ctx, key, true)
}

// InsertNextSigningKey stores a non-signing key created by rotation.
func (s *SQLStore) InsertNextSigningKey(ctx context.Context, key SigningKey) error {
	return s.insertSigningKey(ctx, key, false)
}

func (s *SQLStore) insertSigningKey(ctx context.Context, key SigningKey, first bool) error {
	signing := 0
	if key.Signing {
		signing = 1
	}
	var firstKey any
	if first {
		firstKey = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_signing_keys (kid, alg, signing, first_key, public_key, private_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key.Kid, key.Alg, signing, firstKey, key.PublicKey, key.PrivateKey, time.Now().UTC().Format("2006-01-02 15:04:05.999999"))
	if err != nil {
		if isUniqueViolation(err) {
			return ErrSigningKeyExists
		}
		return sanitizeError(fmt.Errorf("cannot store signing key: %w", err), s.dsn)
	}
	return nil
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "constraint failed")
}

// ReplaceSigningKeyPrivateValue overwrites one stored private key value.
// Tests use it to prove that swapped ciphertexts fail authentication.
func (s *SQLStore) ReplaceSigningKeyPrivateValue(ctx context.Context, kid, value string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_signing_keys SET private_key = ? WHERE kid = ?`, value, kid)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	return nil
}

// PublishedKeyRecord is the public half of a stored signing key plus
// retirement time. Private key bytes are not loaded.
type PublishedKeyRecord struct {
	Kid       string
	Alg       string
	Signing   bool
	PublicKey string
	RetiredAt time.Time
}

// ListPublishedKeyRecords returns public signing-key records in creation
// order. The private key column is not read.
func (s *SQLStore) ListPublishedKeyRecords(ctx context.Context) ([]PublishedKeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT k.kid, k.alg, k.signing, k.public_key, r.retired_at FROM poorter_signing_keys k LEFT JOIN poorter_signing_key_retirements r ON r.kid = k.kid ORDER BY k.created_at, k.kid`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var keys []PublishedKeyRecord
	for rows.Next() {
		var (
			key       PublishedKeyRecord
			signing   int
			retiredAt sql.NullString
		)
		if err := rows.Scan(&key.Kid, &key.Alg, &signing, &key.PublicKey, &retiredAt); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		key.Signing = signing != 0
		if retiredAt.Valid && strings.TrimSpace(retiredAt.String) != "" {
			parsed, err := parseStoredTime(retiredAt.String)
			if err != nil {
				return nil, fmt.Errorf("cannot read signing key retirement")
			}
			key.RetiredAt = parsed
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return keys, nil
}

// RetireSigningKey marks kid as no longer signing and records retiredAt.
func (s *SQLStore) RetireSigningKey(ctx context.Context, kid string, retiredAt time.Time) error {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return fmt.Errorf("missing signing key id")
	}
	if retiredAt.IsZero() {
		retiredAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE poorter_signing_keys SET signing = 0 WHERE kid = ?`, kid)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	if n == 0 {
		return fmt.Errorf("unknown signing key")
	}
	stamp := retiredAt.UTC().Format("2006-01-02 15:04:05.999999")
	if s.driver == DriverMySQL {
		_, err = tx.ExecContext(ctx, `INSERT INTO poorter_signing_key_retirements (kid, retired_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE retired_at = VALUES(retired_at)`, kid, stamp)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO poorter_signing_key_retirements (kid, retired_at) VALUES (?, ?) ON CONFLICT(kid) DO UPDATE SET retired_at = excluded.retired_at`, kid, stamp)
	}
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	if err := tx.Commit(); err != nil {
		return sanitizeError(err, s.dsn)
	}
	return nil
}

// ActivateSigningKey makes kid the only signing key.
func (s *SQLStore) ActivateSigningKey(ctx context.Context, kid string) error {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return fmt.Errorf("missing signing key id")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `UPDATE poorter_signing_keys SET signing = 0`); err != nil {
		return sanitizeError(err, s.dsn)
	}
	res, err := tx.ExecContext(ctx, `UPDATE poorter_signing_keys SET signing = 1 WHERE kid = ?`, kid)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	if n == 0 {
		return fmt.Errorf("unknown signing key")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM poorter_signing_key_retirements WHERE kid = ?`, kid); err != nil {
		return sanitizeError(err, s.dsn)
	}
	if err := tx.Commit(); err != nil {
		return sanitizeError(err, s.dsn)
	}
	return nil
}

func parseStoredTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}
