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

// ConsentRequest is a pending consent decision. RequestHash and CSRFHash
// are one-way hashes; the plaintext request id and CSRF token are never stored.
type ConsentRequest struct {
	RequestHash          string
	CSRFHash             string
	SessionHash          string
	UserID               string
	ClientID             string
	ClientName           string
	RedirectURI          string
	ClientState          string
	HasClientState       bool
	CodeChallenge        string
	Resource             string
	Scope                string
	Nonce                string
	RedirectURIRequested bool
	Fingerprint          string
	AuthTime             time.Time
	CreatedAt            time.Time
	ExpiresAt            time.Time
	DecidedAt            time.Time
}

// ErrConsentRequestNotFound is returned when no matching request hash exists.
var ErrConsentRequestNotFound = errors.New("consent request not found")

// ErrConsentRequestDecided is returned when a decided request is presented again.
var ErrConsentRequestDecided = errors.New("consent request already decided")

// ErrConsentRequestExpired is returned when a request is past its lifetime.
var ErrConsentRequestExpired = errors.New("consent request expired")

const (
	consentRequestColumns = `request_hash, csrf_hash, session_hash, user_id, client_id, client_name, redirect_uri, client_state, has_client_state, code_challenge, resource, scope, nonce, redirect_uri_requested, fingerprint, auth_time, created_at, expires_at, decided_at`
	consentCleanupLimit   = 32
)

// HashConsentSecret returns the stored hash of a consent request id or CSRF token.
func HashConsentSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// InsertConsentRequest stores a pending consent request.
func (s *SQLStore) InsertConsentRequest(ctx context.Context, rec ConsentRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hasState := 0
	if rec.HasClientState {
		hasState = 1
	}
	redirectRequested := 0
	if rec.RedirectURIRequested {
		redirectRequested = 1
	}
	if err := s.cleanupConsentRequests(ctx, rec.CreatedAt); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_consent_requests (
		request_hash, csrf_hash, session_hash, user_id, client_id, client_name, redirect_uri, client_state, has_client_state, code_challenge, resource, scope, nonce, redirect_uri_requested, fingerprint, auth_time, created_at, expires_at, decided_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		rec.RequestHash, rec.CSRFHash, rec.SessionHash, rec.UserID, rec.ClientID, rec.ClientName, rec.RedirectURI, rec.ClientState, hasState, rec.CodeChallenge, rec.Resource, rec.Scope, rec.Nonce, redirectRequested, rec.Fingerprint,
		formatAuthorizationCodeTime(rec.AuthTime), formatAuthorizationCodeTime(rec.CreatedAt), formatAuthorizationCodeTime(rec.ExpiresAt))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store consent request: %w", err), s.dsn)
	}
	return nil
}

func (s *SQLStore) cleanupConsentRequests(ctx context.Context, now time.Time) error {
	stmt := `DELETE FROM poorter_consent_requests
		WHERE request_hash IN (
			SELECT request_hash FROM (
				SELECT request_hash FROM poorter_consent_requests
				WHERE decided_at IS NOT NULL OR expires_at <= ?
				LIMIT ?
			) AS stale_consent_requests
		)`
	_, err := s.db.ExecContext(ctx, stmt, formatAuthorizationCodeTime(now.UTC()), consentCleanupLimit)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot clean consent requests: %w", err), s.dsn)
	}
	return nil
}

// LookupConsentRequest returns a stored consent request by hash.
func (s *SQLStore) LookupConsentRequest(ctx context.Context, requestHash string) (ConsentRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupConsentRequest(ctx, s.db, requestHash, false)
	if err != nil {
		return ConsentRequest{}, err
	}
	if !found {
		return ConsentRequest{}, ErrConsentRequestNotFound
	}
	return rec, nil
}

// ConsumeConsentRequest atomically marks a valid unused request as decided.
func (s *SQLStore) ConsumeConsentRequest(ctx context.Context, requestHash string, now time.Time) (ConsentRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	var (
		out     ConsentRequest
		outcome error
	)
	err := s.withRefreshTx(ctx, func(tx refreshTx) error {
		rec, found, err := s.lookupConsentRequest(ctx, tx, requestHash, true)
		if err != nil {
			return err
		}
		if !found {
			outcome = ErrConsentRequestNotFound
			return nil
		}
		if !rec.DecidedAt.IsZero() {
			out = rec
			outcome = ErrConsentRequestDecided
			return nil
		}
		if !rec.ExpiresAt.After(now) {
			out = rec
			outcome = ErrConsentRequestExpired
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE poorter_consent_requests
			SET decided_at = ?
			WHERE request_hash = ? AND decided_at IS NULL AND expires_at > ?`,
			formatAuthorizationCodeTime(now), requestHash, formatAuthorizationCodeTime(now))
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot consume consent request: %w", err), s.dsn)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot consume consent request: %w", err), s.dsn)
		}
		if affected != 1 {
			out = rec
			outcome = ErrConsentRequestDecided
			return nil
		}
		rec.DecidedAt = now
		out = rec
		return nil
	})
	if err != nil {
		return ConsentRequest{}, err
	}
	if outcome != nil {
		return out, outcome
	}
	return out, nil
}

// ListConsentRequests returns stored consent-request records.
func (s *SQLStore) ListConsentRequests(ctx context.Context) ([]ConsentRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+consentRequestColumns+` FROM poorter_consent_requests`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []ConsentRequest
	for rows.Next() {
		rec, err := scanConsentRequest(rows)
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

func (s *SQLStore) lookupConsentRequest(ctx context.Context, db queryExecer, requestHash string, lock bool) (ConsentRequest, bool, error) {
	query := `SELECT ` + consentRequestColumns + ` FROM poorter_consent_requests WHERE request_hash = ?`
	if lock && s.driver == DriverMySQL {
		query += ` FOR UPDATE`
	}
	row := db.QueryRowContext(ctx, query, requestHash)
	rec, err := scanConsentRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ConsentRequest{}, false, nil
	}
	if err != nil {
		return ConsentRequest{}, false, sanitizeError(err, s.dsn)
	}
	return rec, true, nil
}

func scanConsentRequest(row userScanner) (ConsentRequest, error) {
	var (
		rec               ConsentRequest
		hasState          int
		redirectRequested int
		auth, created     string
		expires           string
		decided           sql.NullString
	)
	if err := row.Scan(&rec.RequestHash, &rec.CSRFHash, &rec.SessionHash, &rec.UserID, &rec.ClientID, &rec.ClientName, &rec.RedirectURI, &rec.ClientState, &hasState, &rec.CodeChallenge, &rec.Resource, &rec.Scope, &rec.Nonce, &redirectRequested, &rec.Fingerprint, &auth, &created, &expires, &decided); err != nil {
		return ConsentRequest{}, err
	}
	rec.HasClientState = hasState != 0
	rec.RedirectURIRequested = redirectRequested != 0
	var err error
	rec.AuthTime, err = parseStoredTime(auth)
	if err != nil {
		return ConsentRequest{}, err
	}
	rec.CreatedAt, err = parseStoredTime(created)
	if err != nil {
		return ConsentRequest{}, err
	}
	rec.ExpiresAt, err = parseStoredTime(expires)
	if err != nil {
		return ConsentRequest{}, err
	}
	if decided.Valid && decided.String != "" {
		rec.DecidedAt, err = parseStoredTime(decided.String)
		if err != nil {
			return ConsentRequest{}, err
		}
	}
	return rec, nil
}
