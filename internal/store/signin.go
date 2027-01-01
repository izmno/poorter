package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const (
	PolicyInvite         = "invite"
	PolicyAllowedEmails  = "allowed_emails"
	PolicyAllowedDomains = "allowed_domains"
	PolicyOpen           = "open"
)

// SignInRequest is a verified upstream identity presented at the callback.
// Raw claims are not stored.
type SignInRequest struct {
	Connector      string
	Issuer         string
	Subject        string
	Email          string
	EmailVerified  bool
	DisplayName    string
	IdentityType   string
	TrustEmail     bool
	Policy         string
	AllowedEmails  []string
	AllowedDomains []string
	Now            time.Time
}

// ResolveSignIn maps a verified upstream identity to a Poorter user id.
// Unknown identities are admitted only when the sign-up policy allows it.
func (s *SQLStore) ResolveSignIn(ctx context.Context, req SignInRequest) (User, error) {
	return s.resolveSignIn(ctx, req, 0)
}

// signInRetryProbe lets a test inject a retryable database error.
var signInRetryProbe func(attempt int) error

func (s *SQLStore) resolveSignIn(ctx context.Context, req SignInRequest, attempt int) (User, error) {
	if attempt >= 5 {
		return User{}, ErrSignUpDenied
	}
	if signInRetryProbe != nil {
		if err := signInRetryProbe(attempt); err != nil {
			if isBusy(err) {
				time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
				return s.resolveSignIn(ctx, req, attempt+1)
			}
			return User{}, err
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.Connector) == "" || strings.TrimSpace(req.Issuer) == "" || strings.TrimSpace(req.Subject) == "" {
		return User{}, ErrSignUpDenied
	}
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	} else {
		req.Now = req.Now.UTC()
	}
	if req.Policy == "" {
		req.Policy = PolicyInvite
	}
	if req.IdentityType == "" {
		req.IdentityType = "oidc"
	}
	req.Email = NormalizeEmail(req.Email)
	if strings.TrimSpace(req.DisplayName) == "" {
		req.DisplayName = req.Email
	}
	if err := checkStoredLen("issuer", req.Issuer, maxIssuerLen); err != nil {
		return User{}, ErrSignUpDenied
	}
	if err := checkStoredLen("subject", req.Subject, maxSubjectLen); err != nil {
		return User{}, ErrSignUpDenied
	}
	if err := checkStoredLen("display name", req.DisplayName, maxDisplayNameLen); err != nil {
		return User{}, ErrSignUpDenied
	}
	if err := checkStoredLen("email", req.Email, maxEmailLen); err != nil {
		return User{}, ErrSignUpDenied
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		if isBusy(err) {
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
			return s.resolveSignIn(ctx, req, attempt+1)
		}
		return User{}, sanitizeError(fmt.Errorf("cannot start sign-in: %w", err), s.dsn)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	user, err := s.resolveSignInTx(ctx, tx, req)
	if err != nil {
		if err == errRetrySignIn || isBusy(err) {
			_ = tx.Rollback()
			committed = true
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
			return s.resolveSignIn(ctx, req, attempt+1)
		}
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		if isBusy(err) {
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
			return s.resolveSignIn(ctx, req, attempt+1)
		}
		return User{}, sanitizeError(fmt.Errorf("cannot finish sign-in: %w", err), s.dsn)
	}
	committed = true
	return user, nil
}

var errRetrySignIn = fmt.Errorf("retry sign-in")

func (s *SQLStore) resolveSignInTx(ctx context.Context, tx *sql.Tx, req SignInRequest) (User, error) {
	ident, found, err := s.lookupIdentity(ctx, tx, req.Connector, req.Issuer, req.Subject)
	if err != nil {
		return User{}, err
	}
	if found {
		user, userFound, err := s.lookupUser(ctx, tx, ident.UserID)
		if err != nil {
			return User{}, err
		}
		if !userFound {
			return User{}, ErrSignUpDenied
		}
		if user.State != UserActive {
			return User{}, ErrUserDisabled
		}
		return user, nil
	}

	if req.TrustEmail && req.EmailVerified && req.Email != "" {
		linked, ok, err := s.linkableUserByEmail(ctx, tx, req.Email)
		if err != nil {
			return User{}, err
		}
		if ok {
			if err := s.insertIdentity(ctx, tx, Identity{
				Connector: req.Connector,
				Issuer:    req.Issuer,
				Subject:   req.Subject,
				UserID:    linked.ID,
				Type:      req.IdentityType,
				CreatedAt: req.Now,
			}); err != nil {
				if err == ErrIdentityLinked {
					return User{}, errRetrySignIn
				}
				return User{}, err
			}
			return linked, nil
		}
	}

	allowed, consumeInvite, err := s.unknownIdentityAllowed(ctx, tx, req)
	if err != nil {
		return User{}, err
	}
	if !allowed {
		return User{}, ErrSignUpDenied
	}
	if consumeInvite {
		ok, err := s.consumeInvite(ctx, tx, req.Email, req.Now)
		if err != nil {
			return User{}, err
		}
		if !ok {
			return User{}, ErrSignUpDenied
		}
	}

	id, err := newUserID()
	if err != nil {
		return User{}, err
	}
	user := User{
		ID:            id,
		DisplayName:   req.DisplayName,
		Email:         req.Email,
		EmailVerified: req.EmailVerified,
		EmailTrusted:  req.TrustEmail && req.EmailVerified,
		State:         UserActive,
		CreatedBy:     CreatedBySignIn,
		CreatedAt:     req.Now,
		UpdatedAt:     req.Now,
	}
	if err := s.insertUser(ctx, tx, user); err != nil {
		return User{}, err
	}
	if err := s.insertIdentity(ctx, tx, Identity{
		Connector: req.Connector,
		Issuer:    req.Issuer,
		Subject:   req.Subject,
		UserID:    user.ID,
		Type:      req.IdentityType,
		CreatedAt: req.Now,
	}); err != nil {
		if err == ErrIdentityLinked {
			return User{}, errRetrySignIn
		}
		return User{}, err
	}
	return user, nil
}

func (s *SQLStore) unknownIdentityAllowed(ctx context.Context, tx *sql.Tx, req SignInRequest) (allowed bool, consumeInvite bool, err error) {
	switch req.Policy {
	case PolicyOpen:
		return true, false, nil
	case PolicyAllowedEmails:
		if !req.EmailVerified || req.Email == "" {
			return false, false, nil
		}
		return emailListed(req.Email, req.AllowedEmails), false, nil
	case PolicyAllowedDomains:
		if !req.EmailVerified || req.Email == "" {
			return false, false, nil
		}
		return domainListed(req.Email, req.AllowedDomains), false, nil
	default:
		if !req.EmailVerified || req.Email == "" {
			return false, false, nil
		}
		unused, err := s.unusedInvite(ctx, tx, req.Email)
		if err != nil {
			return false, false, err
		}
		if unused {
			return true, true, nil
		}
		operator, err := s.operatorUserByEmail(ctx, tx, req.Email)
		if err != nil {
			return false, false, err
		}
		return operator, false, nil
	}
}

func (s *SQLStore) linkableUserByEmail(ctx context.Context, tx *sql.Tx, email string) (User, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+userColumns+` FROM poorter_users WHERE email = ? AND state = ?`, email, UserActive)
	if err != nil {
		return User{}, false, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	var matches []User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return User{}, false, sanitizeError(err, s.dsn)
		}
		if user.EmailTrusted {
			matches = append(matches, user)
		}
	}
	if err := rows.Err(); err != nil {
		return User{}, false, sanitizeError(err, s.dsn)
	}
	if len(matches) != 1 {
		return User{}, false, nil
	}
	return matches[0], true, nil
}

func (s *SQLStore) operatorUserByEmail(ctx context.Context, tx *sql.Tx, email string) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+userColumns+` FROM poorter_users WHERE email = ? AND state = ? AND created_by = ?`,
		email, UserActive, CreatedByOperator)
	if err != nil {
		return false, sanitizeError(err, s.dsn)
	}
	defer func() { _ = rows.Close() }()
	found := false
	for rows.Next() {
		found = true
	}
	if err := rows.Err(); err != nil {
		return false, sanitizeError(err, s.dsn)
	}
	return found, nil
}

func emailListed(email string, allowed []string) bool {
	email = NormalizeEmail(email)
	for _, item := range allowed {
		if NormalizeEmail(item) == email {
			return true
		}
	}
	return false
}

func isBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "busy") ||
		strings.Contains(msg, "deadlock") ||
		strings.Contains(msg, "lock wait timeout") ||
		strings.Contains(msg, "1213") ||
		strings.Contains(msg, "1205")
}

func domainListed(email string, allowed []string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, item := range allowed {
		if strings.ToLower(strings.TrimSpace(item)) == domain {
			return true
		}
	}
	return false
}
