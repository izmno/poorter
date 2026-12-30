package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AuthorizationCode is a stored authorization-code record. CodeHash is a
// one-way hash; the plaintext code is never stored.
type AuthorizationCode struct {
	CodeHash             string
	ClientID             string
	RedirectURI          string
	CodeChallenge        string
	Resource             string
	Scope                string
	Nonce                string
	Subject              string
	IssuedAt             time.Time
	ExpiresAt            time.Time
	AuthTime             time.Time
	ConsumedAt           time.Time
	RevokedAt            time.Time
	RedirectURIRequested bool
}

// ErrAuthorizationCodeNotFound is returned when no matching code hash exists.
var ErrAuthorizationCodeNotFound = errors.New("authorization code not found")

// ErrAuthorizationCodeReplay is returned when a consumed code is presented again.
var ErrAuthorizationCodeReplay = errors.New("authorization code replayed")

// ErrAuthorizationCodeExpired is returned when a code is past its lifetime.
var ErrAuthorizationCodeExpired = errors.New("authorization code expired")

// ErrAuthorizationCodeRevoked is returned when a revoked code is presented.
var ErrAuthorizationCodeRevoked = errors.New("authorization code revoked")

const authorizationCodeColumns = `code_hash, client_id, redirect_uri, code_challenge, resource, scope, nonce, subject, issued_at, expires_at, auth_time, consumed_at, revoked_at, redirect_uri_requested`

// InsertAuthorizationCode stores a hashed authorization code.
func (s *SQLStore) InsertAuthorizationCode(ctx context.Context, rec AuthorizationCode) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var authTime any
	if !rec.AuthTime.IsZero() {
		authTime = formatAuthorizationCodeTime(rec.AuthTime)
	}
	requested := 0
	if rec.RedirectURIRequested {
		requested = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_authorization_codes (
		code_hash, client_id, redirect_uri, code_challenge, resource, scope, nonce, subject, issued_at, expires_at, auth_time, consumed_at, revoked_at, redirect_uri_requested
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
		rec.CodeHash, rec.ClientID, rec.RedirectURI, rec.CodeChallenge, rec.Resource, rec.Scope, rec.Nonce, rec.Subject,
		formatAuthorizationCodeTime(rec.IssuedAt), formatAuthorizationCodeTime(rec.ExpiresAt), authTime, requested)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store authorization code: %w", err), s.dsn)
	}
	return nil
}

// ConsumeAuthorizationCode atomically marks a valid unused code as consumed
// and returns the stored binding. A second presentation revokes the code.
func (s *SQLStore) ConsumeAuthorizationCode(ctx context.Context, codeHash string, now time.Time) (AuthorizationCode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE poorter_authorization_codes
		SET consumed_at = ?
		WHERE code_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
		formatAuthorizationCodeTime(now), codeHash, formatAuthorizationCodeTime(now))
	if err != nil {
		return AuthorizationCode{}, sanitizeError(fmt.Errorf("cannot consume authorization code: %w", err), s.dsn)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return AuthorizationCode{}, sanitizeError(fmt.Errorf("cannot consume authorization code: %w", err), s.dsn)
	}
	rec, found, err := s.lookupAuthorizationCode(ctx, codeHash)
	if err != nil {
		return AuthorizationCode{}, err
	}
	if !found {
		return AuthorizationCode{}, ErrAuthorizationCodeNotFound
	}
	if affected == 1 {
		return rec, nil
	}
	if !rec.ConsumedAt.IsZero() {
		if rec.RevokedAt.IsZero() {
			if err := s.revokeAuthorizationCode(ctx, codeHash, now); err != nil {
				return AuthorizationCode{}, err
			}
			rec.RevokedAt = now
		}
		return rec, ErrAuthorizationCodeReplay
	}
	if !rec.RevokedAt.IsZero() {
		return rec, ErrAuthorizationCodeRevoked
	}
	if !rec.ExpiresAt.After(now) {
		return rec, ErrAuthorizationCodeExpired
	}
	return rec, ErrAuthorizationCodeNotFound
}

// GetAuthorizationCode returns the stored record for a code hash.
func (s *SQLStore) GetAuthorizationCode(ctx context.Context, codeHash string) (AuthorizationCode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupAuthorizationCode(ctx, codeHash)
	if err != nil {
		return AuthorizationCode{}, err
	}
	if !found {
		return AuthorizationCode{}, ErrAuthorizationCodeNotFound
	}
	return rec, nil
}

// ListAuthorizationCodes returns stored authorization-code records.
func (s *SQLStore) ListAuthorizationCodes(ctx context.Context) ([]AuthorizationCode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+authorizationCodeColumns+` FROM poorter_authorization_codes`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []AuthorizationCode
	for rows.Next() {
		rec, err := scanAuthorizationCode(rows)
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

// AuthorizationCodeColumnValues returns every stored column value as text.
// Tests use it to prove that plaintext codes are not stored.
func (s *SQLStore) AuthorizationCodeColumnValues(ctx context.Context) ([]string, error) {
	records, err := s.ListAuthorizationCodes(ctx)
	if err != nil {
		return nil, err
	}
	var values []string
	for _, rec := range records {
		values = append(values,
			rec.CodeHash, rec.ClientID, rec.RedirectURI, rec.CodeChallenge, rec.Resource,
			rec.Scope, rec.Nonce, rec.Subject,
			formatAuthorizationCodeTime(rec.IssuedAt), formatAuthorizationCodeTime(rec.ExpiresAt),
		)
		if !rec.AuthTime.IsZero() {
			values = append(values, formatAuthorizationCodeTime(rec.AuthTime))
		}
		if !rec.ConsumedAt.IsZero() {
			values = append(values, formatAuthorizationCodeTime(rec.ConsumedAt))
		}
		if !rec.RevokedAt.IsZero() {
			values = append(values, formatAuthorizationCodeTime(rec.RevokedAt))
		}
	}
	return values, nil
}

func (s *SQLStore) lookupAuthorizationCode(ctx context.Context, codeHash string) (AuthorizationCode, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+authorizationCodeColumns+` FROM poorter_authorization_codes WHERE code_hash = ?`, codeHash)
	rec, err := scanAuthorizationCode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthorizationCode{}, false, nil
	}
	if err != nil {
		return AuthorizationCode{}, false, sanitizeError(err, s.dsn)
	}
	return rec, true, nil
}

func (s *SQLStore) revokeAuthorizationCode(ctx context.Context, codeHash string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_authorization_codes SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now), codeHash)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke authorization code: %w", err), s.dsn)
	}
	return nil
}

type authorizationCodeScanner interface {
	Scan(dest ...any) error
}

func scanAuthorizationCode(row authorizationCodeScanner) (AuthorizationCode, error) {
	var (
		rec               AuthorizationCode
		issued, expires   string
		authTime          sql.NullString
		consumed, revoked sql.NullString
		requested         int
	)
	if err := row.Scan(&rec.CodeHash, &rec.ClientID, &rec.RedirectURI, &rec.CodeChallenge, &rec.Resource, &rec.Scope, &rec.Nonce, &rec.Subject, &issued, &expires, &authTime, &consumed, &revoked, &requested); err != nil {
		return AuthorizationCode{}, err
	}
	rec.RedirectURIRequested = requested != 0
	var err error
	rec.IssuedAt, err = parseStoredTime(issued)
	if err != nil {
		return AuthorizationCode{}, err
	}
	rec.ExpiresAt, err = parseStoredTime(expires)
	if err != nil {
		return AuthorizationCode{}, err
	}
	if authTime.Valid && authTime.String != "" {
		rec.AuthTime, err = parseStoredTime(authTime.String)
		if err != nil {
			return AuthorizationCode{}, err
		}
	}
	if consumed.Valid && consumed.String != "" {
		rec.ConsumedAt, err = parseStoredTime(consumed.String)
		if err != nil {
			return AuthorizationCode{}, err
		}
	}
	if revoked.Valid && revoked.String != "" {
		rec.RevokedAt, err = parseStoredTime(revoked.String)
		if err != nil {
			return AuthorizationCode{}, err
		}
	}
	return rec, nil
}

func formatAuthorizationCodeTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05.000000")
}
