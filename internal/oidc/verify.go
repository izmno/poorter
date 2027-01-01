package oidc

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// AccessTokenVerification configures the shared access-token verification path
// used by UserInfo and token revocation.
type AccessTokenVerification struct {
	Issuer           string
	Audience         string
	AllowedAudiences []string
	Keys             KeyStore
	Now              time.Time
	Overlap          time.Duration
	CheckExpiry      bool
}

// VerifiedAccessToken is an access token whose signature, algorithm, issuer
// and audience have been checked against the published key set.
type VerifiedAccessToken struct {
	JTI      string
	ClientID string
	Subject  string
	Scope    string
}

// ErrInvalidAccessToken is returned when an access token fails verification.
var ErrInvalidAccessToken = errInvalidAccessToken

// ErrAccessTokenKeysUnavailable is returned when published signing keys cannot
// be loaded.
var ErrAccessTokenKeysUnavailable = errUserinfoUnavailable

// VerifyAccessToken checks an access token against the published key set.
// It rejects alg=none, algorithm confusion, unknown keys and a mismatched
// issuer. CheckExpiry controls whether exp, nbf and iat are enforced.
func VerifyAccessToken(ctx context.Context, opts AccessTokenVerification, raw string) (VerifiedAccessToken, error) {
	header, claims, signingInput, sig, err := parseCompactJWT(raw)
	if err != nil {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if header.Typ != accessTokenType {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if header.Alg == "" || strings.EqualFold(header.Alg, "none") || header.Kid == "" {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if !issuedAccessTokenAlg(header.Alg) {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if len(header.Crit) > 0 && string(header.Crit) != "null" {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}

	key, err := publishedVerifyKeyFor(ctx, opts.Keys, header.Kid, opts.Now, opts.Overlap)
	if err != nil {
		return VerifiedAccessToken{}, err
	}
	if header.Alg != key.alg {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if err := verifyJWTSignature(key, header.Alg, signingInput, sig); err != nil {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}

	issuer := strings.TrimRight(opts.Issuer, "/")
	if claims.Iss != issuer {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if !audienceAccepted(claims.Aud, opts.Audience, opts.AllowedAudiences) {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if claims.Sub == "" || claims.JTI == "" || claims.Exp == nil {
		return VerifiedAccessToken{}, errInvalidAccessToken
	}
	if opts.CheckExpiry {
		now := opts.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if !now.Before(unixTime(*claims.Exp)) {
			return VerifiedAccessToken{}, errInvalidAccessToken
		}
		if claims.Nbf != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Nbf)) {
			return VerifiedAccessToken{}, errInvalidAccessToken
		}
		if claims.Iat != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Iat)) {
			return VerifiedAccessToken{}, errInvalidAccessToken
		}
	}
	return VerifiedAccessToken{
		JTI:      claims.JTI,
		ClientID: claims.ClientID,
		Subject:  claims.Sub,
		Scope:    claims.Scope,
	}, nil
}

// IDTokenVerification configures ID token verification against the published
// key set. CheckExpiry is false for RP-initiated logout hints.
type IDTokenVerification struct {
	Issuer      string
	Keys        KeyStore
	Now         time.Time
	Overlap     time.Duration
	CheckExpiry bool
}

// VerifiedIDToken is an ID token whose signature, algorithm, issuer and
// audience have been checked against the published key set.
type VerifiedIDToken struct {
	Subject  string
	ClientID string
}

// ErrInvalidIDToken is returned when an ID token fails verification.
var ErrInvalidIDToken = errInvalidIDToken

// ErrIDTokenKeysUnavailable is returned when published signing keys cannot
// be loaded.
var ErrIDTokenKeysUnavailable = errUserinfoUnavailable

var errInvalidIDToken = errInvalidAccessToken

const idTokenType = "JWT"

// VerifyIDToken checks an ID token against the published key set.
// It rejects alg=none, algorithm confusion, unknown keys, a mismatched
// issuer, and a missing audience. CheckExpiry controls whether exp, nbf
// and iat are enforced.
func VerifyIDToken(ctx context.Context, opts IDTokenVerification, raw string) (VerifiedIDToken, error) {
	header, claims, signingInput, sig, err := parseCompactJWT(raw)
	if err != nil {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if header.Typ != "" && header.Typ != idTokenType {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if header.Alg == "" || strings.EqualFold(header.Alg, "none") || header.Kid == "" {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if !issuedAccessTokenAlg(header.Alg) {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if len(header.Crit) > 0 && string(header.Crit) != "null" {
		return VerifiedIDToken{}, errInvalidIDToken
	}

	key, err := publishedVerifyKeyFor(ctx, opts.Keys, header.Kid, opts.Now, opts.Overlap)
	if err != nil {
		if err == errUserinfoUnavailable {
			return VerifiedIDToken{}, err
		}
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if header.Alg != key.alg {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if err := verifyJWTSignature(key, header.Alg, signingInput, sig); err != nil {
		return VerifiedIDToken{}, errInvalidIDToken
	}

	issuer := strings.TrimRight(opts.Issuer, "/")
	if claims.Iss != issuer {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	clientID, ok := idTokenAudience(claims.Aud, claims.Azp)
	if !ok {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if claims.Sub == "" || claims.Exp == nil {
		return VerifiedIDToken{}, errInvalidIDToken
	}
	if opts.CheckExpiry {
		now := opts.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if !now.Before(unixTime(*claims.Exp)) {
			return VerifiedIDToken{}, errInvalidIDToken
		}
		if claims.Nbf != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Nbf)) {
			return VerifiedIDToken{}, errInvalidIDToken
		}
		if claims.Iat != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Iat)) {
			return VerifiedIDToken{}, errInvalidIDToken
		}
	}
	return VerifiedIDToken{
		Subject:  claims.Sub,
		ClientID: clientID,
	}, nil
}

func idTokenAudience(raw json.RawMessage, azp string) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return "", false
		}
		if azp != "" && azp != single {
			return "", false
		}
		return single, true
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil || len(many) == 0 {
		return "", false
	}
	if azp != "" {
		if audienceContains(raw, azp) {
			return azp, true
		}
		return "", false
	}
	if len(many) == 1 && many[0] != "" {
		return many[0], true
	}
	return "", false
}

func issuedAccessTokenAlg(alg string) bool {
	switch alg {
	case "RS256", "ES256", "EdDSA":
		return true
	default:
		return false
	}
}

func publishedVerifyKeyFor(ctx context.Context, keys KeyStore, kid string, now time.Time, overlap time.Duration) (publishedVerifyKey, error) {
	if keys == nil {
		return publishedVerifyKey{}, errUserinfoUnavailable
	}
	records, err := keys.ListPublishedKeyRecords(ctx)
	if err != nil {
		return publishedVerifyKey{}, errUserinfoUnavailable
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if overlap <= 0 {
		overlap = DefaultOverlap
	}
	for _, record := range records {
		if record.Kid != kid || !publishRecord(record, now, overlap) {
			continue
		}
		pub, err := parsePublishedPublicKey(record)
		if err != nil {
			return publishedVerifyKey{}, errInvalidAccessToken
		}
		return publishedVerifyKey{alg: record.Alg, pub: pub}, nil
	}
	return publishedVerifyKey{}, errInvalidAccessToken
}
