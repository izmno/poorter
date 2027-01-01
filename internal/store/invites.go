package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Invite allows the holder of an email address to get an account under the invite policy.
type Invite struct {
	Email      string
	CreatedAt  time.Time
	ConsumedAt time.Time
}

// ErrInviteNotFound is returned when no invite exists for the email.
var ErrInviteNotFound = errors.New("invite not found")

// CreateInvite stores one unused invite for email. A second invite for the
// same email keeps the existing row.
func (s *SQLStore) CreateInvite(ctx context.Context, email string, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	email = NormalizeEmail(email)
	if email == "" {
		return fmt.Errorf("email is required")
	}
	if err := checkStoredLen("email", email, maxEmailLen); err != nil {
		return err
	}
	now = now.UTC()
	existing, found, err := s.lookupInvite(ctx, s.db, email)
	if err != nil {
		return err
	}
	if found {
		if existing.ConsumedAt.IsZero() {
			return nil
		}
		_, err := s.db.ExecContext(ctx, `UPDATE poorter_invites SET created_at = ?, consumed_at = NULL WHERE email = ?`,
			formatAuthorizationCodeTime(now), email)
		if err != nil {
			return sanitizeError(fmt.Errorf("cannot store invite: %w", err), s.dsn)
		}
		return nil
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO poorter_invites (email, created_at, consumed_at) VALUES (?, ?, NULL)`,
		email, formatAuthorizationCodeTime(now))
	if err != nil {
		if uniqueConflict(err) {
			return nil
		}
		return sanitizeError(fmt.Errorf("cannot store invite: %w", err), s.dsn)
	}
	return nil
}

// GetInvite returns the invite for email.
func (s *SQLStore) GetInvite(ctx context.Context, email string) (Invite, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	invite, found, err := s.lookupInvite(ctx, s.db, NormalizeEmail(email))
	if err != nil {
		return Invite{}, err
	}
	if !found {
		return Invite{}, ErrInviteNotFound
	}
	return invite, nil
}

func (s *SQLStore) lookupInvite(ctx context.Context, db queryExecer, email string) (Invite, bool, error) {
	var (
		invite   Invite
		created  string
		consumed sql.NullString
	)
	err := db.QueryRowContext(ctx, `SELECT email, created_at, consumed_at FROM poorter_invites WHERE email = ?`, email).
		Scan(&invite.Email, &created, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return Invite{}, false, nil
	}
	if err != nil {
		return Invite{}, false, sanitizeError(err, s.dsn)
	}
	invite.CreatedAt, err = parseStoredTime(created)
	if err != nil {
		return Invite{}, false, err
	}
	if consumed.Valid && consumed.String != "" {
		invite.ConsumedAt, err = parseStoredTime(consumed.String)
		if err != nil {
			return Invite{}, false, err
		}
	}
	return invite, true, nil
}

func (s *SQLStore) consumeInvite(ctx context.Context, db queryExecer, email string, now time.Time) (bool, error) {
	res, err := db.ExecContext(ctx, `UPDATE poorter_invites SET consumed_at = ? WHERE email = ? AND consumed_at IS NULL`,
		formatAuthorizationCodeTime(now.UTC()), email)
	if err != nil {
		return false, sanitizeError(fmt.Errorf("cannot consume invite: %w", err), s.dsn)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, sanitizeError(fmt.Errorf("cannot consume invite: %w", err), s.dsn)
	}
	return affected == 1, nil
}

func (s *SQLStore) unusedInvite(ctx context.Context, db queryExecer, email string) (bool, error) {
	invite, found, err := s.lookupInvite(ctx, db, email)
	if err != nil {
		return false, err
	}
	return found && invite.ConsumedAt.IsZero(), nil
}
