package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	UserActive   = "active"
	UserDisabled = "disabled"

	CreatedByOperator = "operator"
	CreatedBySignIn   = "sign_in"
)

// User is a Poorter account. ID is a UUID used as the token subject.
type User struct {
	ID            string
	DisplayName   string
	Email         string
	EmailVerified bool
	EmailTrusted  bool
	State         string
	CreatedBy     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ErrUserNotFound is returned when no matching user exists.
var ErrUserNotFound = errors.New("user not found")

// ErrUserDisabled is returned when a disabled user tries to sign in.
var ErrUserDisabled = errors.New("user disabled")

// ErrSignUpDenied is returned when the sign-up policy refuses an unknown identity.
var ErrSignUpDenied = errors.New("sign-up denied")

// ErrIdentityLinked is returned when an identity key already belongs to a user.
var ErrIdentityLinked = errors.New("identity already linked")

const userColumns = `id, display_name, email, email_verified, email_trusted, state, created_by, created_at, updated_at`

// CreateOperatorUser inserts an active user created by the operator.
func (s *SQLStore) CreateOperatorUser(ctx context.Context, email string, now time.Time) (User, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	email = NormalizeEmail(email)
	if email == "" {
		return User{}, fmt.Errorf("email is required")
	}
	if err := checkStoredLen("email", email, maxEmailLen); err != nil {
		return User{}, err
	}
	if err := checkStoredLen("display name", email, maxDisplayNameLen); err != nil {
		return User{}, err
	}
	id, err := newUserID()
	if err != nil {
		return User{}, err
	}
	now = now.UTC()
	user := User{
		ID:            id,
		DisplayName:   email,
		Email:         email,
		EmailVerified: false,
		EmailTrusted:  true,
		State:         UserActive,
		CreatedBy:     CreatedByOperator,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.insertUser(ctx, s.db, user); err != nil {
		return User{}, err
	}
	return user, nil
}

// GetUser returns the user with id.
func (s *SQLStore) GetUser(ctx context.Context, id string) (User, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	user, found, err := s.lookupUser(ctx, s.db, id)
	if err != nil {
		return User{}, err
	}
	if !found {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

// ListUsers returns stored users.
func (s *SQLStore) ListUsers(ctx context.Context) ([]User, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM poorter_users`)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		out = append(out, user)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return out, nil
}

// FindUsersByEmail returns users whose email matches, ignoring case.
func (s *SQLStore) FindUsersByEmail(ctx context.Context, email string) ([]User, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	email = NormalizeEmail(email)
	if email == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM poorter_users WHERE email = ?`, email)
	if err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, sanitizeError(err, s.dsn)
		}
		out = append(out, user)
	}
	if err := rows.Err(); err != nil {
		return nil, sanitizeError(err, s.dsn)
	}
	return out, nil
}

// DisableUser marks the user disabled and revokes that user's refresh-token
// grants and access tokens in the same transaction.
func (s *SQLStore) DisableUser(ctx context.Context, id string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	return s.withRefreshTx(ctx, func(tx refreshTx) error {
		if _, _, err := s.lockUserTx(ctx, tx, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE poorter_users SET state = ?, updated_at = ? WHERE id = ?`,
			UserDisabled, formatAuthorizationCodeTime(now), id)
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot disable user: %w", err), s.dsn)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot disable user: %w", err), s.dsn)
		}
		if affected == 0 {
			var found string
			err := tx.QueryRowContext(ctx, `SELECT id FROM poorter_users WHERE id = ?`, id).Scan(&found)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrUserNotFound
			}
			if err != nil {
				return sanitizeError(err, s.dsn)
			}
		}
		grants, err := s.grantIDsForSubject(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, grantID := range grants {
			if err := s.lockRefreshGrantTx(ctx, tx, grantID); err != nil {
				return err
			}
			if err := s.revokeRefreshGrantTx(ctx, tx, grantID, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE poorter_authorization_codes
			SET revoked_at = ?
			WHERE subject = ? AND revoked_at IS NULL AND expires_at > ?`,
			formatAuthorizationCodeTime(now), id, formatAuthorizationCodeTime(now)); err != nil {
			return sanitizeError(fmt.Errorf("cannot revoke authorization code: %w", err), s.dsn)
		}
		if err := s.revokeUserSessionsTx(ctx, tx, id, now); err != nil {
			return err
		}
		return nil
	})
}

// ConfirmTokenIssue locks the user row and reports whether tokens just stored
// for subject and codeHash may be returned. A disabled user or a revoked code
// or grant causes those tokens to be revoked.
func (s *SQLStore) ConfirmTokenIssue(ctx context.Context, subject, codeHash string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	now = now.UTC()
	var outcome error
	err := s.withRefreshTx(ctx, func(tx refreshTx) error {
		state, found, err := s.lockUserTx(ctx, tx, subject)
		if err != nil {
			return err
		}
		codeRevoked, err := s.codeRevokedTx(ctx, tx, codeHash)
		if err != nil {
			return err
		}
		grantRevoked, err := s.grantRevokedTx(ctx, tx, codeHash)
		if err != nil {
			return err
		}
		if (found && state != UserActive) || codeRevoked || grantRevoked {
			if err := s.revokeRefreshGrantTx(ctx, tx, codeHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE poorter_authorization_codes SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL`,
				formatAuthorizationCodeTime(now), codeHash); err != nil {
				return sanitizeError(fmt.Errorf("cannot revoke authorization code: %w", err), s.dsn)
			}
			outcome = ErrUserDisabled
			return nil
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outcome
}

func (s *SQLStore) lockUserTx(ctx context.Context, tx refreshTx, id string) (string, bool, error) {
	query := `SELECT state FROM poorter_users WHERE id = ?`
	if s.driver == DriverMySQL {
		query += ` FOR UPDATE`
	}
	var state string
	err := tx.QueryRowContext(ctx, query, id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, sanitizeError(err, s.dsn)
	}
	return state, true, nil
}

func (s *SQLStore) codeRevokedTx(ctx context.Context, tx refreshTx, codeHash string) (bool, error) {
	var revoked sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM poorter_authorization_codes WHERE code_hash = ?`, codeHash).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, sanitizeError(err, s.dsn)
	}
	return revoked.Valid && revoked.String != "", nil
}

func (s *SQLStore) grantRevokedTx(ctx context.Context, tx refreshTx, grantID string) (bool, error) {
	var revoked sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM poorter_refresh_tokens WHERE grant_id = ? AND revoked_at IS NOT NULL LIMIT 1`, grantID).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, sanitizeError(err, s.dsn)
	}
	return revoked.Valid && revoked.String != "", nil
}

func (s *SQLStore) grantIDsForSubject(ctx context.Context, tx refreshTx, subject string) ([]string, error) {
	seen := map[string]struct{}{}
	var grants []string
	add := func(query string) error {
		rows, err := tx.QueryContext(ctx, query, subject)
		if err != nil {
			return sanitizeError(err, s.dsn)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return sanitizeError(err, s.dsn)
			}
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			grants = append(grants, id)
		}
		return rows.Err()
	}
	if err := add(`SELECT grant_id FROM poorter_refresh_tokens WHERE subject = ?`); err != nil {
		return nil, err
	}
	if err := add(`SELECT code_hash FROM poorter_authorization_codes WHERE subject = ?`); err != nil {
		return nil, err
	}
	return grants, nil
}

// DisableUsersByEmail disables every active user with email.
func (s *SQLStore) DisableUsersByEmail(ctx context.Context, email string, now time.Time) (int, error) {
	users, err := s.FindUsersByEmail(ctx, email)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, user := range users {
		if user.State != UserActive {
			continue
		}
		if err := s.DisableUser(ctx, user.ID, now); err != nil {
			return count, err
		}
		count++
	}
	if count == 0 {
		return 0, ErrUserNotFound
	}
	return count, nil
}

// UserClaims is the profile data UserInfo may release for a subject.
type UserClaims struct {
	Name          string
	Email         string
	EmailVerified bool
}

// LookupUserClaims returns stored profile claims for sub. A missing user
// returns a zero value and no error.
func (s *SQLStore) LookupUserClaims(ctx context.Context, sub string) (UserClaims, error) {
	user, err := s.GetUser(ctx, sub)
	if errors.Is(err, ErrUserNotFound) {
		return UserClaims{}, nil
	}
	if err != nil {
		return UserClaims{}, err
	}
	return UserClaims{
		Name:          user.DisplayName,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
	}, nil
}

// UserActive reports whether id names an active user. found is false when
// no user row exists, which leaves non-user subjects from earlier tests unchanged.
func (s *SQLStore) UserActive(ctx context.Context, id string) (active bool, found bool, err error) {
	user, err := s.GetUser(ctx, id)
	if errors.Is(err, ErrUserNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return user.State == UserActive, true, nil
}

type queryExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *SQLStore) insertUser(ctx context.Context, db queryExecer, user User) error {
	verified := 0
	if user.EmailVerified {
		verified = 1
	}
	trusted := 0
	if user.EmailTrusted {
		trusted = 1
	}
	_, err := db.ExecContext(ctx, `INSERT INTO poorter_users (
		id, display_name, email, email_verified, email_trusted, state, created_by, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.ID, user.DisplayName, user.Email, verified, trusted, user.State, user.CreatedBy,
		formatAuthorizationCodeTime(user.CreatedAt), formatAuthorizationCodeTime(user.UpdatedAt))
	if err != nil {
		return sanitizeError(fmt.Errorf("cannot store user: %w", err), s.dsn)
	}
	return nil
}

func (s *SQLStore) lookupUser(ctx context.Context, db queryExecer, id string) (User, bool, error) {
	row := db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM poorter_users WHERE id = ?`, id)
	user, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, sanitizeError(err, s.dsn)
	}
	return user, true, nil
}

type userScanner interface {
	Scan(dest ...any) error
}

func scanUser(row userScanner) (User, error) {
	var (
		user             User
		verified         int
		trusted          int
		created, updated string
	)
	if err := row.Scan(&user.ID, &user.DisplayName, &user.Email, &verified, &trusted, &user.State, &user.CreatedBy, &created, &updated); err != nil {
		return User{}, err
	}
	user.EmailVerified = verified != 0
	user.EmailTrusted = trusted != 0
	var err error
	user.CreatedAt, err = parseStoredTime(created)
	if err != nil {
		return User{}, err
	}
	user.UpdatedAt, err = parseStoredTime(updated)
	if err != nil {
		return User{}, err
	}
	return user, nil
}

const (
	maxDisplayNameLen = 255
	maxEmailLen       = 320
	maxIssuerLen      = 512
	maxSubjectLen     = 255
)

func checkStoredLen(name, value string, max int) error {
	if utf8.RuneCountInString(value) > max {
		return fmt.Errorf("%s is too long", name)
	}
	return nil
}

// NormalizeEmail trims space and lowercases an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func newUserID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("cannot allocate user id")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
