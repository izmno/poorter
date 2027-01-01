// Package policy holds operator policy checks, including sign-up.
package policy

import (
	"fmt"
	"strings"
)

const (
	SignupInvite         = "invite"
	SignupAllowedEmails  = "allowed_emails"
	SignupAllowedDomains = "allowed_domains"
	SignupOpen           = "open"
)

// Signup is the configured sign-up policy. An empty Policy means invite.
type Signup struct {
	Policy         string
	AllowedEmails  []string
	AllowedDomains []string
}

// NormalizeSignup returns the effective policy, defaulting to invite.
func NormalizeSignup(cfg Signup) (Signup, error) {
	mode := strings.TrimSpace(cfg.Policy)
	if mode == "" {
		mode = SignupInvite
	}
	switch mode {
	case SignupInvite, SignupAllowedEmails, SignupAllowedDomains, SignupOpen:
	default:
		return Signup{}, fmt.Errorf("invalid value for key %q", "signup.policy")
	}
	cfg.Policy = mode
	return cfg, nil
}
