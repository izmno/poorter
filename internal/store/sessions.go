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

const (
	defaultSessionIdleLifetime     = 12 * time.Hour
	defaultSessionAbsoluteLifetime = 7 * 24 * time.Hour
)

// Session is a stored browser SSO session. SessionHash is a one-way hash;
// the plaintext session id is never stored.
type Session struct {
	SessionHash string
	UserID      string
	CreatedAt   time.Time
	LastUsedAt  time.Time
	AuthTime    time.Time
	RevokedAt   time.Time
}

// ErrSessionNotFound is returned when no matching session hash exists.
var ErrSessionNotFound = errors.New("session not found")

// ErrSessionExpired is returned when a session is past its idle or absolute lifetime.
var ErrSessionExpired = errors.New("session expired")

// ErrSessionRevoked is returned when a revoked session is presented.
var ErrSessionRevoked = errors.New("session revoked")

const sessionColumns = `session_hash, user_id, created_at, last_used_at, auth_time, revoked_at`

// HashSessionID returns the stored hash of a session id.
func HashSessionID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// InsertSession stores a hashed session record.
func (s *SQLStore) InsertSession(ctx context.Context, rec Session) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_sessions (
		session_hash, user_id, created_at, last_used_at, auth_time, revoked_at
	) VALUES (?, ?, ?, ?, ?, NULL)`,
		rec.SessionHash, rec.UserID,
		formatAuthorizationCodeTime(rec.CreatedAt),
		formatAuthorizationCodeTime(rec.LastUsedAt),
		formatAuthorizationCodeTime(rec.AuthTime))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store session: %w", err), s.dsn)
	}
	return nil
}

// GetSession returns the stored record for a session hash.
func (s *SQLStore) GetSession(ctx context.Context, sessionHash string) (Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupSession(ctx, s.db, sessionHash, false)
	if err != nil {
		return Session{}, err
	}
	if !found {
		return Session{}, ErrSessionNotFound
	}
	return rec, nil
}

// ListSessions returns stored session records.
func (s *SQLStore) ListSessions(ctx context.Context) ([]Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM poorter_sessions`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var out []Session
	for rows.Next() {
		rec, err := scanSession(rows)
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

// UseSession returns a valid session and records that it was used at now.
// A missing, revoked, expired, or disabled-user session is not valid.
func (s *SQLStore) UseSession(ctx context.Context, sessionHash string, now time.Time, idle, absolute time.Duration) (Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	var (
		out     Session
		outcome error
	)
	err := s.withRefreshTx(ctx, func(tx refreshTx) error {
		rec, found, err := s.lookupSession(ctx, tx, sessionHash, true)
		if err != nil {
			return err
		}
		if !found {
			outcome = ErrSessionNotFound
			return nil
		}
		if !rec.RevokedAt.IsZero() {
			outcome = ErrSessionRevoked
			return nil
		}
		if sessionExpired(rec, now, idle, absolute) {
			outcome = ErrSessionExpired
			return nil
		}
		state, userFound, err := s.lockUserTx(ctx, tx, rec.UserID)
		if err != nil {
			return err
		}
		if !userFound || state != UserActive {
			outcome = ErrUserDisabled
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE poorter_sessions SET last_used_at = ? WHERE session_hash = ? AND revoked_at IS NULL`,
			formatAuthorizationCodeTime(now), sessionHash); err != nil {
			return sanitizeError(fmt.Errorf("cannot update session: %w", err), s.dsn)
		}
		rec.LastUsedAt = now
		out = rec
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	if outcome != nil {
		return Session{}, outcome
	}
	return out, nil
}

// RevokeSession marks one session revoked.
func (s *SQLStore) RevokeSession(ctx context.Context, sessionHash string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now.UTC()), sessionHash)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke session: %w", err), s.dsn)
	}
	return nil
}

// RevokeUserSessions marks every live session for userID revoked.
func (s *SQLStore) RevokeUserSessions(ctx context.Context, userID string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.withRefreshTx(ctx, func(tx refreshTx) error {
		return s.revokeUserSessionsTx(ctx, tx, userID, now.UTC())
	})
}

func (s *SQLStore) revokeUserSessionsTx(ctx context.Context, tx refreshTx, userID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE poorter_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		formatAuthorizationCodeTime(now), userID); err != nil {
		return sanitizeError(fmt.Errorf("cannot revoke session: %w", err), s.dsn)
	}
	return nil
}

func (s *SQLStore) lookupSession(ctx context.Context, db queryExecer, sessionHash string, lock bool) (Session, bool, error) {
	query := `SELECT ` + sessionColumns + ` FROM poorter_sessions WHERE session_hash = ?`
	if lock && s.driver == DriverMySQL {
		query += ` FOR UPDATE`
	}
	row := db.QueryRowContext(ctx, query, sessionHash)
	rec, err := scanSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, sanitizeError(err, s.dsn)
	}
	return rec, true, nil
}

func sessionExpired(rec Session, now time.Time, idle, absolute time.Duration) bool {
	if idle <= 0 {
		idle = defaultSessionIdleLifetime
	}
	if absolute <= 0 {
		absolute = defaultSessionAbsoluteLifetime
	}
	if !now.Before(rec.LastUsedAt.Add(idle)) {
		return true
	}
	if !now.Before(rec.CreatedAt.Add(absolute)) {
		return true
	}
	return false
}

func scanSession(row userScanner) (Session, error) {
	var (
		rec                     Session
		created, lastUsed, auth string
		revoked                 sql.NullString
	)
	if err := row.Scan(&rec.SessionHash, &rec.UserID, &created, &lastUsed, &auth, &revoked); err != nil {
		return Session{}, err
	}
	var err error
	rec.CreatedAt, err = parseStoredTime(created)
	if err != nil {
		return Session{}, err
	}
	rec.LastUsedAt, err = parseStoredTime(lastUsed)
	if err != nil {
		return Session{}, err
	}
	rec.AuthTime, err = parseStoredTime(auth)
	if err != nil {
		return Session{}, err
	}
	if revoked.Valid && revoked.String != "" {
		rec.RevokedAt, err = parseStoredTime(revoked.String)
		if err != nil {
			return Session{}, err
		}
	}
	return rec, nil
}
