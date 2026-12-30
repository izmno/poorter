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
	return s.withSigningKeyLock(ctx, func(conn *sql.Conn) error {
		return s.insertNextSigningKeyLocked(ctx, conn, key)
	})
}

// ApplyKeyRotation creates a next key when none exists, or promotes the
// existing next key and retires the previous signing key.
func (s *SQLStore) ApplyKeyRotation(ctx context.Context, retiredAt time.Time, createNext func() (SigningKey, error)) (kid, alg string, promoted bool, err error) {
	err = s.withSigningKeyLock(ctx, func(conn *sql.Conn) error {
		records, listErr := s.listPublishedKeyRecordsOn(ctx, conn)
		if listErr != nil {
			return listErr
		}
		next, signing, classErr := classifyRotationKeys(records)
		if classErr != nil {
			return classErr
		}
		if signing.Kid == "" {
			return fmt.Errorf("no active signing key; use keys generate")
		}
		if next.Kid != "" {
			if promoteErr := s.promoteNextSigningKeyLocked(ctx, conn, signing.Kid, next.Kid, retiredAt); promoteErr != nil {
				return promoteErr
			}
			kid, alg, promoted = next.Kid, next.Alg, true
			return nil
		}
		if createNext == nil {
			return fmt.Errorf("cannot create signing key")
		}
		record, createErr := createNext()
		if createErr != nil {
			return createErr
		}
		if insertErr := s.insertNextSigningKeyLocked(ctx, conn, record); insertErr != nil {
			return insertErr
		}
		kid, alg, promoted = record.Kid, record.Alg, false
		return nil
	})
	return kid, alg, promoted, err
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
	return s.listPublishedKeyRecords(ctx)
}

func (s *SQLStore) listPublishedKeyRecords(ctx context.Context) ([]PublishedKeyRecord, error) {
	return s.listPublishedKeyRecordsOn(ctx, s.db)
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func (s *SQLStore) listPublishedKeyRecordsOn(ctx context.Context, q queryer) ([]PublishedKeyRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT k.kid, k.alg, k.signing, k.public_key, r.retired_at FROM poorter_signing_keys k LEFT JOIN poorter_signing_key_retirements r ON r.kid = k.kid ORDER BY k.created_at, k.kid`)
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
	return s.withSigningKeyLock(ctx, func(conn *sql.Conn) error {
		return s.retireSigningKeyLocked(ctx, conn, kid, retiredAt)
	})
}

// DeactivateSigningKey refuses to clear the signing flag unless a retirement
// time is recorded in the same transaction.
func (s *SQLStore) DeactivateSigningKey(ctx context.Context, kid string, retiredAt time.Time) error {
	if retiredAt.IsZero() {
		return fmt.Errorf("cannot deactivate a signing key without recording retirement")
	}
	return s.RetireSigningKey(ctx, kid, retiredAt)
}

func (s *SQLStore) insertNextSigningKeyLocked(ctx context.Context, conn *sql.Conn, key SigningKey) error {
	records, err := s.listPublishedKeyRecordsOn(ctx, conn)
	if err != nil {
		return err
	}
	next, _, err := classifyRotationKeys(records)
	if err != nil {
		return err
	}
	if next.Kid != "" {
		return fmt.Errorf("a next signing key already exists")
	}
	return s.insertSigningKeyOn(ctx, conn, key, false)
}

func (s *SQLStore) promoteNextSigningKeyLocked(ctx context.Context, conn *sql.Conn, signingKID, nextKID string, retiredAt time.Time) error {
	if retiredAt.IsZero() {
		retiredAt = time.Now().UTC()
	}
	return s.withConnTx(ctx, conn, func(exec execer) error {
		if err := s.deactivateSigningKeyTx(ctx, exec, signingKID, retiredAt); err != nil {
			return err
		}
		res, err := exec.ExecContext(ctx, `UPDATE poorter_signing_keys SET signing = 1 WHERE kid = ? AND signing = 0`, nextKID)
		if err != nil {
			return sanitizeError(err, s.dsn)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return sanitizeError(err, s.dsn)
		}
		if n != 1 {
			return fmt.Errorf("cannot promote next signing key")
		}
		if _, err := exec.ExecContext(ctx, `DELETE FROM poorter_signing_key_retirements WHERE kid = ?`, nextKID); err != nil {
			return sanitizeError(err, s.dsn)
		}
		return nil
	})
}

func (s *SQLStore) retireSigningKeyLocked(ctx context.Context, conn *sql.Conn, kid string, retiredAt time.Time) error {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return fmt.Errorf("missing signing key id")
	}
	if retiredAt.IsZero() {
		return fmt.Errorf("cannot deactivate a signing key without recording retirement")
	}
	return s.withConnTx(ctx, conn, func(exec execer) error {
		return s.deactivateSigningKeyTx(ctx, exec, kid, retiredAt)
	})
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *SQLStore) withConnTx(ctx context.Context, conn *sql.Conn, fn func(execer) error) error {
	if s.driver == DriverSQLite {
		return fn(conn)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return sanitizeError(err, s.dsn)
	}
	return nil
}

func (s *SQLStore) deactivateSigningKeyTx(ctx context.Context, exec execer, kid string, retiredAt time.Time) error {
	if retiredAt.IsZero() {
		return fmt.Errorf("cannot deactivate a signing key without recording retirement")
	}
	res, err := exec.ExecContext(ctx, `UPDATE poorter_signing_keys SET signing = 0 WHERE kid = ?`, kid)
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
		_, err = exec.ExecContext(ctx, `INSERT INTO poorter_signing_key_retirements (kid, retired_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE retired_at = VALUES(retired_at)`, kid, stamp)
	} else {
		_, err = exec.ExecContext(ctx, `INSERT INTO poorter_signing_key_retirements (kid, retired_at) VALUES (?, ?) ON CONFLICT(kid) DO UPDATE SET retired_at = excluded.retired_at`, kid, stamp)
	}
	if err != nil {
		return sanitizeError(err, s.dsn)
	}
	return nil
}

func (s *SQLStore) insertSigningKeyOn(ctx context.Context, conn *sql.Conn, key SigningKey, first bool) error {
	signing := 0
	if key.Signing {
		signing = 1
	}
	var firstKey any
	if first {
		firstKey = 1
	}
	_, err := conn.ExecContext(ctx, `INSERT INTO poorter_signing_keys (kid, alg, signing, first_key, public_key, private_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key.Kid, key.Alg, signing, firstKey, key.PublicKey, key.PrivateKey, time.Now().UTC().Format("2006-01-02 15:04:05.999999"))
	if err != nil {
		if isUniqueViolation(err) {
			return ErrSigningKeyExists
		}
		return sanitizeError(fmt.Errorf("cannot store signing key: %w", err), s.dsn)
	}
	return nil
}

func classifyRotationKeys(records []PublishedKeyRecord) (next, signing PublishedKeyRecord, err error) {
	for _, record := range records {
		if record.Signing {
			if signing.Kid != "" {
				return PublishedKeyRecord{}, PublishedKeyRecord{}, fmt.Errorf("multiple signing keys are stored")
			}
			signing = record
			continue
		}
		if record.RetiredAt.IsZero() {
			if next.Kid != "" {
				return PublishedKeyRecord{}, PublishedKeyRecord{}, fmt.Errorf("multiple next signing keys are stored")
			}
			next = record
		}
	}
	return next, signing, nil
}

func (s *SQLStore) withSigningKeyLock(ctx context.Context, fn func(*sql.Conn) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot reach database: %w", err), s.dsn)
	}
	defer func() { _ = conn.Close() }()

	unlock, err := s.lockSigningKeys(ctx, conn)
	if err != nil {
		return err
	}
	ok := false
	defer func() { unlock(ok) }()
	if err := fn(conn); err != nil {
		return err
	}
	ok = true
	return nil
}

func (s *SQLStore) lockSigningKeys(ctx context.Context, conn *sql.Conn) (func(bool), error) {
	switch s.driver {
	case DriverMySQL:
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, signingKeyLockName, 30).Scan(&got); err != nil {
			return nil, sanitizeError(fmt.Errorf("cannot lock signing keys: %w", err), s.dsn)
		}
		if !got.Valid || got.Int64 != 1 {
			return nil, fmt.Errorf("cannot lock signing keys")
		}
		return func(bool) {
			_, _ = conn.ExecContext(context.Background(), `SELECT RELEASE_LOCK(?)`, signingKeyLockName)
		}, nil
	case DriverSQLite:
		if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout = 30000`); err != nil {
			return nil, sanitizeError(fmt.Errorf("cannot lock signing keys: %w", err), s.dsn)
		}
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			return nil, sanitizeError(fmt.Errorf("cannot lock signing keys: %w", err), s.dsn)
		}
		return func(ok bool) {
			if ok {
				_, _ = conn.ExecContext(context.Background(), `COMMIT`)
				return
			}
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}, nil
	default:
		return nil, fmt.Errorf("unknown database type for setting store.driver")
	}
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
