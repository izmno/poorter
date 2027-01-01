package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestVerifyIDTokenAcceptsIssuedToken(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issueTyped(t, "JWT", tokenSpec{Scope: "openid", Sub: testSubject, Aud: "web-app"})
	got, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer:      testIssuer,
		Keys:        env.store,
		Now:         env.now,
		CheckExpiry: true,
	}, token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != testSubject || got.ClientID != "web-app" {
		t.Fatalf("verified = %+v", got)
	}
}

func TestVerifyIDTokenIgnoresExpiryWhenAsked(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issueTyped(t, "JWT", tokenSpec{
		Scope: "openid",
		Sub:   testSubject,
		Aud:   "web-app",
		Exp:   env.now.Add(-time.Minute),
	})
	if _, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer:      testIssuer,
		Keys:        env.store,
		Now:         env.now,
		CheckExpiry: true,
	}, token); err == nil {
		t.Fatal("expired token was accepted with CheckExpiry")
	}
	got, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer:      testIssuer,
		Keys:        env.store,
		Now:         env.now,
		CheckExpiry: false,
	}, token)
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != "web-app" {
		t.Fatalf("client = %q", got.ClientID)
	}
}

func TestVerifyIDTokenRejectsAccessTokenAndBadIssuer(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	access := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	if _, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer: testIssuer,
		Keys:   env.store,
		Now:    env.now,
	}, access); err == nil {
		t.Fatal("access token was accepted as an ID token")
	}
	wrongIss := env.issueTyped(t, "JWT", tokenSpec{Scope: "openid", Sub: testSubject, Aud: "web-app", Iss: "https://other.example.com"})
	if _, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer: testIssuer,
		Keys:   env.store,
		Now:    env.now,
	}, wrongIss); err == nil {
		t.Fatal("wrong issuer was accepted")
	}
	tampered := tamperSignature(env.issueTyped(t, "JWT", tokenSpec{Scope: "openid", Sub: testSubject, Aud: "web-app"}))
	if _, err := VerifyIDToken(context.Background(), IDTokenVerification{
		Issuer: testIssuer,
		Keys:   env.store,
		Now:    env.now,
	}, tampered); err == nil {
		t.Fatal("tampered signature was accepted")
	}
}
