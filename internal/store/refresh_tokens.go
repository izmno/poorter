package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RefreshToken is a stored refresh-token record. TokenHash is a one-way hash.
type RefreshToken struct {
	TokenHash string
	UserID    string
	ClientID  string
	Scope     string
	Nonce     string
	IssuedAt  time.Time
	ExpiresAt time.Time
	RevokedAt time.Time
}

// ErrRefreshTokenNotFound is returned when no matching refresh-token hash exists.
var ErrRefreshTokenNotFound = errors.New("refresh token not found")

const refreshTokenColumns = `token_hash, user_id, client_id, scope, nonce, issued_at, expires_at, revoked_at`

// InsertRefreshToken stores a hashed refresh token.
func (s *SQLStore) InsertRefreshToken(ctx context.Context, rec RefreshToken) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_refresh_tokens (
		token_hash, user_id, client_id, scope, nonce, issued_at, expires_at, revoked_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
		rec.TokenHash, rec.UserID, rec.ClientID, rec.Scope, rec.Nonce,
		formatAuthorizationCodeTime(rec.IssuedAt), formatAuthorizationCodeTime(rec.ExpiresAt))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store refresh token: %w", err), s.dsn)
	}
	return nil
}

// GetRefreshToken returns the stored record for a token hash.
func (s *SQLStore) GetRefreshToken(ctx context.Context, tokenHash string) (RefreshToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupRefreshToken(ctx, tokenHash)
	if err != nil {
		return RefreshToken{}, err
	}
	if !found {
		return RefreshToken{}, ErrRefreshTokenNotFound
	}
	return rec, nil
}

// RevokeRefreshToken marks one refresh token revoked.
func (s *SQLStore) RevokeRefreshToken(ctx context.Context, tokenHash string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now.UTC()), tokenHash)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke refresh token: %w", err), s.dsn)
	}
	return nil
}

// RevokeRefreshTokensForUser marks every refresh token of userID revoked.
func (s *SQLStore) RevokeRefreshTokensForUser(ctx context.Context, userID string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now.UTC()), userID)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke refresh token: %w", err), s.dsn)
	}
	return nil
}

func (s *SQLStore) lookupRefreshToken(ctx context.Context, tokenHash string) (RefreshToken, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+refreshTokenColumns+` FROM poorter_refresh_tokens WHERE token_hash = ?`, tokenHash)
	var (
		rec             RefreshToken
		issued, expires string
		revoked         sql.NullString
	)
	err := row.Scan(&rec.TokenHash, &rec.UserID, &rec.ClientID, &rec.Scope, &rec.Nonce, &issued, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, false, nil
	}
	if err != nil {
		return RefreshToken{}, false, sanitizeError(err, s.dsn)
	}
	rec.IssuedAt, err = parseStoredTime(issued)
	if err != nil {
		return RefreshToken{}, false, err
	}
	rec.ExpiresAt, err = parseStoredTime(expires)
	if err != nil {
		return RefreshToken{}, false, err
	}
	if revoked.Valid && revoked.String != "" {
		rec.RevokedAt, err = parseStoredTime(revoked.String)
		if err != nil {
			return RefreshToken{}, false, err
		}
	}
	return rec, true, nil
}
