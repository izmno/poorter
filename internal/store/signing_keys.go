package store

import (
	"context"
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
