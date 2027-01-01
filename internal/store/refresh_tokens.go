package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RefreshToken is a stored refresh-token record. TokenHash is a one-way hash;
// the plaintext token is never stored. Grant metadata is copied onto every
// token in the family so a later rotation can issue tokens without a second
// table.
type RefreshToken struct {
	TokenHash      string
	GrantID        string
	ClientID       string
	Subject        string
	Scope          string
	Resource       string
	Nonce          string
	AuthTime       time.Time
	GrantCreatedAt time.Time
	IssuedAt       time.Time
	ConsumedAt     time.Time
	RevokedAt      time.Time
}

// ErrRefreshTokenNotFound is returned when no matching refresh-token hash exists.
var ErrRefreshTokenNotFound = errors.New("refresh token not found")

// ErrRefreshTokenReuse is returned when a consumed refresh token is presented again.
var ErrRefreshTokenReuse = errors.New("refresh token reused")

// ErrRefreshTokenRevoked is returned when a revoked refresh token is presented.
var ErrRefreshTokenRevoked = errors.New("refresh token revoked")

// ErrRefreshTokenExpired is returned when a refresh token is past its idle or absolute lifetime.
var ErrRefreshTokenExpired = errors.New("refresh token expired")

// ErrRefreshTokenClientMismatch is returned when a refresh token is presented by a different client.
var ErrRefreshTokenClientMismatch = errors.New("refresh token client mismatch")

const refreshTokenColumns = `token_hash, grant_id, client_id, subject, scope, resource, nonce, auth_time, grant_created_at, issued_at, consumed_at, revoked_at`

const insertRefreshTokenSQL = `INSERT INTO poorter_refresh_tokens (
	token_hash, grant_id, client_id, subject, scope, resource, nonce, auth_time, grant_created_at, issued_at, consumed_at, revoked_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`

// InsertRefreshToken stores a hashed refresh token.
func (s *SQLStore) InsertRefreshToken(ctx context.Context, rec RefreshToken) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, insertRefreshTokenSQL, refreshTokenInsertArgs(rec)...)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store refresh token: %w", err), s.dsn)
	}
	return nil
}

func refreshTokenInsertArgs(rec RefreshToken) []any {
	var authTime any
	if !rec.AuthTime.IsZero() {
		authTime = formatAuthorizationCodeTime(rec.AuthTime)
	}
	return []any{
		rec.TokenHash, rec.GrantID, rec.ClientID, rec.Subject, rec.Scope, rec.Resource, rec.Nonce, authTime,
		formatAuthorizationCodeTime(rec.GrantCreatedAt), formatAuthorizationCodeTime(rec.IssuedAt),
	}
}

// GetRefreshToken returns the stored record for a token hash.
func (s *SQLStore) GetRefreshToken(ctx context.Context, tokenHash string) (RefreshToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupRefreshToken(ctx, s.db, tokenHash, false)
	if err != nil {
		return RefreshToken{}, err
	}
	if !found {
		return RefreshToken{}, ErrRefreshTokenNotFound
	}
	return rec, nil
}

// RotateRefreshToken atomically consumes oldHash and stores next. A second
// presentation of a consumed token revokes the whole grant, including access
// tokens that share the grant id.
func (s *SQLStore) RotateRefreshToken(ctx context.Context, oldHash, clientID string, next RefreshToken, now time.Time, idle, absolute time.Duration) (RefreshToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	var previous RefreshToken
	var outcome error
	err := s.withRefreshTx(ctx, func(tx refreshTx) error {
		rec, found, err := s.lookupRefreshToken(ctx, tx, oldHash, true)
		if err != nil {
			return err
		}
		if !found {
			outcome = ErrRefreshTokenNotFound
			return nil
		}
		previous = rec
		if rec.ClientID != clientID {
			outcome = ErrRefreshTokenClientMismatch
			return nil
		}
		if !rec.ConsumedAt.IsZero() {
			if err := s.revokeRefreshGrantTx(ctx, tx, rec.GrantID, now); err != nil {
				return err
			}
			outcome = ErrRefreshTokenReuse
			return nil
		}
		if !rec.RevokedAt.IsZero() {
			outcome = ErrRefreshTokenRevoked
			return nil
		}
		if refreshTokenExpired(rec, now, idle, absolute) {
			outcome = ErrRefreshTokenExpired
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE poorter_refresh_tokens
			SET consumed_at = ?
			WHERE token_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL`,
			formatAuthorizationCodeTime(now), oldHash)
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot consume refresh token: %w", err), s.dsn)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot consume refresh token: %w", err), s.dsn)
		}
		if affected != 1 {
			current, stillThere, lookupErr := s.lookupRefreshToken(ctx, tx, oldHash, true)
			if lookupErr != nil {
				return lookupErr
			}
			if !stillThere {
				outcome = ErrRefreshTokenNotFound
				return nil
			}
			previous = current
			if !current.ConsumedAt.IsZero() {
				if err := s.revokeRefreshGrantTx(ctx, tx, current.GrantID, now); err != nil {
					return err
				}
				outcome = ErrRefreshTokenReuse
				return nil
			}
			if !current.RevokedAt.IsZero() {
				outcome = ErrRefreshTokenRevoked
				return nil
			}
			outcome = ErrRefreshTokenNotFound
			return nil
		}
		next.GrantID = rec.GrantID
		next.ClientID = rec.ClientID
		next.Subject = rec.Subject
		next.Resource = rec.Resource
		next.Nonce = rec.Nonce
		next.AuthTime = rec.AuthTime
		next.GrantCreatedAt = rec.GrantCreatedAt
		next.IssuedAt = now
		if next.Scope == "" {
			next.Scope = rec.Scope
		}
		if _, err := tx.ExecContext(ctx, insertRefreshTokenSQL, refreshTokenInsertArgs(next)...); err != nil {
			return sanitizeError(fmt.Errorf("cannot store refresh token: %w", err), s.dsn)
		}
		previous.ConsumedAt = now
		return nil
	})
	if err != nil {
		return previous, err
	}
	if outcome != nil {
		return previous, outcome
	}
	return previous, nil
}

// RevokeRefreshGrant marks every refresh token and access token of grantID as revoked.
func (s *SQLStore) RevokeRefreshGrant(ctx context.Context, grantID string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if grantID == "" {
		return nil
	}
	return s.withRefreshTx(ctx, func(tx refreshTx) error {
		return s.revokeRefreshGrantTx(ctx, tx, grantID, now.UTC())
	})
}

func (s *SQLStore) revokeRefreshGrantTx(ctx context.Context, tx refreshTx, grantID string, now time.Time) error {
	stamp := formatAuthorizationCodeTime(now)
	if _, err := tx.ExecContext(ctx, `UPDATE poorter_refresh_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL`, stamp, grantID); err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke refresh token: %w", err), s.dsn)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE poorter_access_tokens SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL`, stamp, grantID); err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke access token: %w", err), s.dsn)
	}
	return nil
}

// ListRefreshTokens returns stored refresh-token records.
func (s *SQLStore) ListRefreshTokens(ctx context.Context) ([]RefreshToken, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+refreshTokenColumns+` FROM poorter_refresh_tokens`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []RefreshToken
	for rows.Next() {
		rec, err := scanRefreshToken(rows)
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

// RefreshTokenColumnValues returns every stored column value as text.
// Tests use it to prove that plaintext refresh tokens are not stored.
func (s *SQLStore) RefreshTokenColumnValues(ctx context.Context) ([]string, error) {
	records, err := s.ListRefreshTokens(ctx)
	if err != nil {
		return nil, err
	}
	var values []string
	for _, rec := range records {
		values = append(values,
			rec.TokenHash, rec.GrantID, rec.ClientID, rec.Subject, rec.Scope, rec.Resource, rec.Nonce,
			formatAuthorizationCodeTime(rec.GrantCreatedAt), formatAuthorizationCodeTime(rec.IssuedAt),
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

type refreshQuery interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type refreshTx interface {
	refreshQuery
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *SQLStore) lookupRefreshToken(ctx context.Context, q refreshQuery, tokenHash string, forUpdate bool) (RefreshToken, bool, error) {
	query := `SELECT ` + refreshTokenColumns + ` FROM poorter_refresh_tokens WHERE token_hash = ?`
	if forUpdate && s.driver == DriverMySQL {
		query += ` FOR UPDATE`
	}
	rec, err := scanRefreshToken(q.QueryRowContext(ctx, query, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, false, nil
	}
	if err != nil {
		return RefreshToken{}, false, sanitizeError(err, s.dsn)
	}
	return rec, true, nil
}

func (s *SQLStore) withRefreshTx(ctx context.Context, fn func(refreshTx) error) error {
	if s.driver == DriverSQLite {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot reach database: %w", err), s.dsn)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			return sanitizeError(fmt.Errorf("cannot start refresh token transaction: %w", err), s.dsn)
		}
		committed := false
		defer func() {
			if !committed {
				_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
			}
		}()
		if err := fn(conn); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return sanitizeError(fmt.Errorf("cannot commit refresh token transaction: %w", err), s.dsn)
		}
		committed = true
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot start refresh token transaction: %w", err), s.dsn)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return sanitizeError(fmt.Errorf("cannot commit refresh token transaction: %w", err), s.dsn)
	}
	return nil
}

func refreshTokenExpired(rec RefreshToken, now time.Time, idle, absolute time.Duration) bool {
	if idle <= 0 {
		idle = 14 * 24 * time.Hour
	}
	if absolute <= 0 {
		absolute = 90 * 24 * time.Hour
	}
	if !now.Before(rec.IssuedAt.Add(idle)) {
		return true
	}
	if !now.Before(rec.GrantCreatedAt.Add(absolute)) {
		return true
	}
	return false
}

func scanRefreshToken(row authorizationCodeScanner) (RefreshToken, error) {
	var (
		rec                  RefreshToken
		authTime             sql.NullString
		grantCreated, issued string
		consumed, revoked    sql.NullString
	)
	if err := row.Scan(&rec.TokenHash, &rec.GrantID, &rec.ClientID, &rec.Subject, &rec.Scope, &rec.Resource, &rec.Nonce, &authTime, &grantCreated, &issued, &consumed, &revoked); err != nil {
		return RefreshToken{}, err
	}
	var err error
	rec.GrantCreatedAt, err = parseStoredTime(grantCreated)
	if err != nil {
		return RefreshToken{}, err
	}
	rec.IssuedAt, err = parseStoredTime(issued)
	if err != nil {
		return RefreshToken{}, err
	}
	if authTime.Valid && authTime.String != "" {
		rec.AuthTime, err = parseStoredTime(authTime.String)
		if err != nil {
			return RefreshToken{}, err
		}
	}
	if consumed.Valid && consumed.String != "" {
		rec.ConsumedAt, err = parseStoredTime(consumed.String)
		if err != nil {
			return RefreshToken{}, err
		}
	}
	if revoked.Valid && revoked.String != "" {
		rec.RevokedAt, err = parseStoredTime(revoked.String)
		if err != nil {
			return RefreshToken{}, err
		}
	}
	return rec, nil
}
