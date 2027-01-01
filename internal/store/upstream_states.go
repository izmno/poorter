package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// UpstreamState is a pending upstream sign-in. StateHash and CookieHash
// are one-way hashes; the plaintext state and cookie nonce are never stored.
type UpstreamState struct {
	StateHash         string
	Connector         string
	CookieHash        string
	PKCEVerifier      string
	Nonce             string
	ClientID          string
	RedirectURI       string
	ClientState       string
	HasClientState    bool
	CodeChallenge     string
	Resource          string
	Scope             string
	ClientNonce       string
	PreApproved       bool
	RedirectRequested bool
	CreatedAt         time.Time
	ExpiresAt         time.Time
	ConsumedAt        time.Time
}

// ErrUpstreamStateNotFound is returned when no matching state hash exists.
var ErrUpstreamStateNotFound = errors.New("upstream state not found")

// ErrUpstreamStateConsumed is returned when a state is presented again.
var ErrUpstreamStateConsumed = errors.New("upstream state already used")

// ErrUpstreamStateExpired is returned when a state is past its lifetime.
var ErrUpstreamStateExpired = errors.New("upstream state expired")

// InsertUpstreamState stores a pending upstream sign-in.
func (s *SQLStore) InsertUpstreamState(ctx context.Context, rec UpstreamState) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hasState := 0
	if rec.HasClientState {
		hasState = 1
	}
	preApproved := 0
	if rec.PreApproved {
		preApproved = 1
	}
	redirectRequested := 0
	if rec.RedirectRequested {
		redirectRequested = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO poorter_upstream_states (
		state_hash, connector, cookie_hash, pkce_verifier, nonce, client_id, redirect_uri, client_state, has_client_state, code_challenge, resource, scope, client_nonce, pre_approved, redirect_uri_requested, created_at, expires_at, consumed_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		rec.StateHash, rec.Connector, rec.CookieHash, rec.PKCEVerifier, rec.Nonce, rec.ClientID, rec.RedirectURI, rec.ClientState, hasState, rec.CodeChallenge, rec.Resource, rec.Scope, rec.ClientNonce, preApproved, redirectRequested,
		formatAuthorizationCodeTime(rec.CreatedAt), formatAuthorizationCodeTime(rec.ExpiresAt))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store upstream state: %w", err), s.dsn)
	}
	return nil
}

// LookupUpstreamState returns a stored upstream state by hash.
func (s *SQLStore) LookupUpstreamState(ctx context.Context, stateHash string) (UpstreamState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := s.lookupUpstreamState(ctx, stateHash)
	if err != nil {
		return UpstreamState{}, err
	}
	if !found {
		return UpstreamState{}, ErrUpstreamStateNotFound
	}
	return rec, nil
}

// ConsumeUpstreamState atomically marks a valid unused state as consumed.
func (s *SQLStore) ConsumeUpstreamState(ctx context.Context, stateHash string, now time.Time) (UpstreamState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE poorter_upstream_states
		SET consumed_at = ?
		WHERE state_hash = ? AND consumed_at IS NULL AND expires_at >= ?`,
		formatAuthorizationCodeTime(now), stateHash, formatAuthorizationCodeTime(now))
	if err != nil {
		return UpstreamState{}, sanitizeError(fmt.Errorf("cannot consume upstream state: %w", err), s.dsn)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return UpstreamState{}, sanitizeError(fmt.Errorf("cannot consume upstream state: %w", err), s.dsn)
	}
	rec, found, err := s.lookupUpstreamState(ctx, stateHash)
	if err != nil {
		return UpstreamState{}, err
	}
	if !found {
		return UpstreamState{}, ErrUpstreamStateNotFound
	}
	if affected == 1 {
		return rec, nil
	}
	if !rec.ConsumedAt.IsZero() {
		return rec, ErrUpstreamStateConsumed
	}
	if !rec.ExpiresAt.After(now) {
		return rec, ErrUpstreamStateExpired
	}
	return rec, ErrUpstreamStateNotFound
}

// ListUpstreamStates returns stored upstream-state records.
func (s *SQLStore) ListUpstreamStates(ctx context.Context) ([]UpstreamState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT state_hash, connector, cookie_hash, pkce_verifier, nonce, client_id, redirect_uri, client_state, has_client_state, code_challenge, resource, scope, client_nonce, pre_approved, redirect_uri_requested, created_at, expires_at, consumed_at FROM poorter_upstream_states`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()

	var out []UpstreamState
	for rows.Next() {
		rec, err := scanUpstreamState(rows)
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

func (s *SQLStore) lookupUpstreamState(ctx context.Context, stateHash string) (UpstreamState, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT state_hash, connector, cookie_hash, pkce_verifier, nonce, client_id, redirect_uri, client_state, has_client_state, code_challenge, resource, scope, client_nonce, pre_approved, redirect_uri_requested, created_at, expires_at, consumed_at FROM poorter_upstream_states WHERE state_hash = ?`, stateHash)
	rec, err := scanUpstreamState(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UpstreamState{}, false, nil
	}
	if err != nil {
		return UpstreamState{}, false, sanitizeError(err, s.dsn)
	}
	return rec, true, nil
}

func scanUpstreamState(row authorizationCodeScanner) (UpstreamState, error) {
	var (
		rec               UpstreamState
		hasState          int
		preApproved       int
		redirectRequested int
		created, expires  string
		consumed          sql.NullString
	)
	if err := row.Scan(&rec.StateHash, &rec.Connector, &rec.CookieHash, &rec.PKCEVerifier, &rec.Nonce, &rec.ClientID, &rec.RedirectURI, &rec.ClientState, &hasState, &rec.CodeChallenge, &rec.Resource, &rec.Scope, &rec.ClientNonce, &preApproved, &redirectRequested, &created, &expires, &consumed); err != nil {
		return UpstreamState{}, err
	}
	rec.HasClientState = hasState != 0
	rec.PreApproved = preApproved != 0
	rec.RedirectRequested = redirectRequested != 0
	var err error
	rec.CreatedAt, err = parseStoredTime(created)
	if err != nil {
		return UpstreamState{}, err
	}
	rec.ExpiresAt, err = parseStoredTime(expires)
	if err != nil {
		return UpstreamState{}, err
	}
	if consumed.Valid && consumed.String != "" {
		rec.ConsumedAt, err = parseStoredTime(consumed.String)
		if err != nil {
			return UpstreamState{}, err
		}
	}
	return rec, nil
}
