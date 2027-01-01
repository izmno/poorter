package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// RegisteredClient is a stored dynamic client registration. Secret and
// registration-token values are stored only as hashes.
type RegisteredClient struct {
	ID                          string
	Name                        string
	ApplicationType             string
	RedirectURIs                []string
	PostLogoutRedirectURIs      []string
	GrantTypes                  []string
	ResponseTypes               []string
	TokenEndpointAuthMethod     string
	IssuedAt                    time.Time
	LastUsedAt                  time.Time
	ClientSecretHash            string
	RegistrationAccessTokenHash string
}

// ErrRegisteredClientNotFound is returned when no matching client id exists.
var ErrRegisteredClientNotFound = errors.New("registered client not found")

const registeredClientColumns = `client_id, client_name, application_type, redirect_uris, post_logout_redirect_uris, grant_types, response_types, token_endpoint_auth_method, issued_at, last_used_at, client_secret_hash, registration_access_token_hash`

// HashRegisteredSecret returns the stored hash of a client secret or
// registration access token.
func HashRegisteredSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// InsertRegisteredClient stores one dynamic client registration.
func (s *SQLStore) InsertRegisteredClient(ctx context.Context, rec RegisteredClient) error {
	if ctx == nil {
		ctx = context.Background()
	}
	redirects, err := encodeStringList(rec.RedirectURIs)
	if err != nil {
		return fmt.Errorf("cannot store registered client")
	}
	postLogout, err := encodeStringList(rec.PostLogoutRedirectURIs)
	if err != nil {
		return fmt.Errorf("cannot store registered client")
	}
	grants, err := encodeStringList(rec.GrantTypes)
	if err != nil {
		return fmt.Errorf("cannot store registered client")
	}
	responses, err := encodeStringList(rec.ResponseTypes)
	if err != nil {
		return fmt.Errorf("cannot store registered client")
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO poorter_registered_clients (
		client_id, client_name, application_type, redirect_uris, post_logout_redirect_uris,
		grant_types, response_types, token_endpoint_auth_method, issued_at, last_used_at,
		client_secret_hash, registration_access_token_hash
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Name, rec.ApplicationType, redirects, postLogout, grants, responses,
		rec.TokenEndpointAuthMethod,
		formatAuthorizationCodeTime(rec.IssuedAt),
		formatAuthorizationCodeTime(rec.LastUsedAt),
		nullIfEmpty(rec.ClientSecretHash),
		nullIfEmpty(rec.RegistrationAccessTokenHash),
	)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store registered client: %w", err), s.dsn)
	}
	return nil
}

// GetRegisteredClient returns the stored registration for clientID.
func (s *SQLStore) GetRegisteredClient(ctx context.Context, clientID string) (RegisteredClient, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+registeredClientColumns+` FROM poorter_registered_clients WHERE client_id = ?`, clientID)
	rec, err := scanRegisteredClient(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RegisteredClient{}, ErrRegisteredClientNotFound
		}
		return RegisteredClient{}, sanitizeError(fmt.Errorf("cannot read registered client: %w", err), s.dsn)
	}
	return rec, nil
}

// ListRegisteredClients returns stored registrations.
func (s *SQLStore) ListRegisteredClients(ctx context.Context) ([]RegisteredClient, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+registeredClientColumns+` FROM poorter_registered_clients ORDER BY client_id`)
	if err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot list registered clients: %w", err), s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var out []RegisteredClient
	for rows.Next() {
		rec, err := scanRegisteredClient(rows)
		if err != nil {
			return nil, sanitizeError(fmt.Errorf("cannot list registered clients: %w", err), s.dsn)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(fmt.Errorf("cannot list registered clients: %w", err), s.dsn)
	}
	return out, nil
}

// TouchRegisteredClient records a successful token issuance for clientID.
func (s *SQLStore) TouchRegisteredClient(ctx context.Context, clientID string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE poorter_registered_clients SET last_used_at = ? WHERE client_id = ?`,
		formatAuthorizationCodeTime(now), clientID)
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot update registered client: %w", err), s.dsn)
	}
	return nil
}

// DeleteExpiredRegisteredClients removes registrations unused since cutoff.
func (s *SQLStore) DeleteExpiredRegisteredClients(ctx context.Context, cutoff time.Time) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM poorter_registered_clients WHERE last_used_at < ?`, formatAuthorizationCodeTime(cutoff))
	if err != nil {
		return 0, sanitizeError(fmt.Errorf("cannot delete expired registered clients: %w", err), s.dsn)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, sanitizeError(fmt.Errorf("cannot delete expired registered clients: %w", err), s.dsn)
	}
	return int(n), nil
}

type registeredClientScanner interface {
	Scan(dest ...any) error
}

func scanRegisteredClient(row registeredClientScanner) (RegisteredClient, error) {
	var rec RegisteredClient
	var redirects, postLogout, grants, responses string
	var issued, lastUsed string
	var secretHash, tokenHash sql.NullString
	if err := row.Scan(
		&rec.ID, &rec.Name, &rec.ApplicationType, &redirects, &postLogout, &grants, &responses,
		&rec.TokenEndpointAuthMethod, &issued, &lastUsed, &secretHash, &tokenHash,
	); err != nil {
		return RegisteredClient{}, err
	}
	var err error
	rec.RedirectURIs, err = decodeStringList(redirects)
	if err != nil {
		return RegisteredClient{}, err
	}
	rec.PostLogoutRedirectURIs, err = decodeStringList(postLogout)
	if err != nil {
		return RegisteredClient{}, err
	}
	rec.GrantTypes, err = decodeStringList(grants)
	if err != nil {
		return RegisteredClient{}, err
	}
	rec.ResponseTypes, err = decodeStringList(responses)
	if err != nil {
		return RegisteredClient{}, err
	}
	rec.IssuedAt, err = parseStoredTime(issued)
	if err != nil {
		return RegisteredClient{}, err
	}
	rec.LastUsedAt, err = parseStoredTime(lastUsed)
	if err != nil {
		return RegisteredClient{}, err
	}
	if secretHash.Valid {
		rec.ClientSecretHash = secretHash.String
	}
	if tokenHash.Valid {
		rec.RegistrationAccessTokenHash = tokenHash.String
	}
	return rec, nil
}

func encodeStringList(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	body, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func decodeStringList(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, err
	}
	return values, nil
}

func nullIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}
