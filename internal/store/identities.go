package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Identity is a verified upstream login method bound to one user.
type Identity struct {
	Connector string
	Issuer    string
	Subject   string
	UserID    string
	Type      string
	CreatedAt time.Time
}

const identityColumns = `connector, issuer, subject, user_id, type, created_at`

// IdentityKeyHash returns the stored key for (connector, issuer, subject).
func IdentityKeyHash(connector, issuer, subject string) string {
	sum := sha256.Sum256(lengthPrefixed(connector, issuer, subject))
	return hex.EncodeToString(sum[:])
}

func lengthPrefixed(parts ...string) []byte {
	var buf []byte
	for _, part := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		buf = append(buf, n[:]...)
		buf = append(buf, part...)
	}
	return buf
}

// LookupIdentity returns the identity for the key, if it exists.
func (s *SQLStore) LookupIdentity(ctx context.Context, connector, issuer, subject string) (Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ident, found, err := s.lookupIdentity(ctx, s.db, connector, issuer, subject)
	if err != nil {
		return Identity{}, err
	}
	if !found {
		return Identity{}, ErrUserNotFound
	}
	return ident, nil
}

// LinkIdentity binds an identity key to userID. The key cannot be moved to another user.
func (s *SQLStore) LinkIdentity(ctx context.Context, ident Identity) error {
	if ctx == nil {
		ctx = context.Background()
	}
	existing, found, err := s.lookupIdentity(ctx, s.db, ident.Connector, ident.Issuer, ident.Subject)
	if err != nil {
		return err
	}
	if found {
		if existing.UserID != ident.UserID {
			return ErrIdentityLinked
		}
		return nil
	}
	return s.insertIdentity(ctx, s.db, ident)
}

// ListIdentities returns stored identities.
func (s *SQLStore) ListIdentities(ctx context.Context) ([]Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+identityColumns+` FROM poorter_identities`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var out []Identity
	for rows.Next() {
		ident, err := scanIdentity(rows)
		if err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		out = append(out, ident)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return out, nil
}

func (s *SQLStore) lookupIdentity(ctx context.Context, db queryExecer, connector, issuer, subject string) (Identity, bool, error) {
	row := db.QueryRowContext(ctx, `SELECT `+identityColumns+` FROM poorter_identities WHERE key_hash = ?`,
		IdentityKeyHash(connector, issuer, subject))
	ident, err := scanIdentity(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, sanitizeError(err, s.dsn)
	}
	return ident, true, nil
}

func (s *SQLStore) insertIdentity(ctx context.Context, db queryExecer, ident Identity) error {
	if ident.CreatedAt.IsZero() {
		ident.CreatedAt = time.Now().UTC()
	}
	if ident.Type == "" {
		ident.Type = "oidc"
	}
	_, err := db.ExecContext(ctx, `INSERT INTO poorter_identities (
		key_hash, connector, issuer, subject, user_id, type, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		IdentityKeyHash(ident.Connector, ident.Issuer, ident.Subject),
		ident.Connector, ident.Issuer, ident.Subject, ident.UserID, ident.Type,
		formatAuthorizationCodeTime(ident.CreatedAt))
	if err != nil {
		if uniqueConflict(err) {
			return ErrIdentityLinked
		}
		return sanitizeError(fmt.Errorf("cannot store identity: %w", err), s.dsn)
	}
	return nil
}

func scanIdentity(row userScanner) (Identity, error) {
	var (
		ident   Identity
		created string
	)
	if err := row.Scan(&ident.Connector, &ident.Issuer, &ident.Subject, &ident.UserID, &ident.Type, &created); err != nil {
		return Identity{}, err
	}
	parsed, err := parseStoredTime(created)
	if err != nil {
		return Identity{}, err
	}
	ident.CreatedAt = parsed
	return ident, nil
}

func uniqueConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "constraint failed")
}
