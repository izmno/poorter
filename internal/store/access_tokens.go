package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AccessToken is a stored access-token record. Only the token id is stored;
// the JWT itself is never persisted.
type AccessToken struct {
	JTI       string
	CodeHash  string
	ExpiresAt time.Time
	RevokedAt time.Time
}

// ErrAccessTokenNotFound is returned when no matching access-token id exists.
var ErrAccessTokenNotFound = errors.New("access token not found")

// InsertAccessToken records an issued access token so a later code replay
// can revoke it.
func (s *SQLStore) InsertAccessToken(ctx context.Context, rec AccessToken) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_access_tokens (jti, code_hash, expires_at, revoked_at) VALUES (?, ?, ?, NULL)`,
		rec.JTI, rec.CodeHash, formatAuthorizationCodeTime(rec.ExpiresAt))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store access token: %w", err), s.dsn)
	}
	return nil
}

// RevokeAccessTokensForCode marks every access token issued from codeHash as revoked.
func (s *SQLStore) RevokeAccessTokensForCode(ctx context.Context, codeHash string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_access_tokens SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now.UTC()), codeHash)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke access token: %w", err), s.dsn)
	}
	return nil
}

// GetAccessToken returns the stored record for an access-token id.
func (s *SQLStore) GetAccessToken(ctx context.Context, jti string) (AccessToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		rec     AccessToken
		expires string
		revoked sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT jti, code_hash, expires_at, revoked_at FROM poorter_access_tokens WHERE jti = ?`, jti).
		Scan(&rec.JTI, &rec.CodeHash, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessToken{}, ErrAccessTokenNotFound
	}
	if err != nil {
		return AccessToken{}, sanitizeError(err, s.dsn)
	}
	parsed, err := parseStoredTime(expires)
	if err != nil {
		return AccessToken{}, sanitizeError(err, s.dsn)
	}
	rec.ExpiresAt = parsed
	if revoked.Valid && revoked.String != "" {
		rec.RevokedAt, err = parseStoredTime(revoked.String)
		if err != nil {
			return AccessToken{}, sanitizeError(err, s.dsn)
		}
	}
	return rec, nil
}

// AccessTokenRevoked reports whether the access token id is recorded as revoked.
func (s *SQLStore) AccessTokenRevoked(ctx context.Context, jti string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT revoked_at FROM poorter_access_tokens WHERE jti = ?`, jti).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrAccessTokenNotFound
	}
	if err != nil {
		return false, sanitizeError(err, s.dsn)
	}
	return revoked.Valid && revoked.String != "", nil
}

// ListAccessTokens returns stored access-token records.
func (s *SQLStore) ListAccessTokens(ctx context.Context) ([]AccessToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT jti, code_hash, expires_at, revoked_at FROM poorter_access_tokens`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []AccessToken
	for rows.Next() {
		var (
			rec     AccessToken
			expires string
			revoked sql.NullString
		)
		if err := rows.Scan(&rec.JTI, &rec.CodeHash, &expires, &revoked); err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		parsed, err := parseStoredTime(expires)
		if err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		rec.ExpiresAt = parsed
		if revoked.Valid && revoked.String != "" {
			rec.RevokedAt, err = parseStoredTime(revoked.String)
			if err != nil {
				return nil, sanitizeError(err, s.dsn)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return out, nil
}
