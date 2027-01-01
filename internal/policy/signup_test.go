package policy

import "testing"

func TestNormalizeSignupDefaultsToInvite(t *testing.T) {
	got, err := NormalizeSignup(Signup{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy != SignupInvite {
		t.Fatalf("policy = %q, want invite", got.Policy)
	}
}

func TestNormalizeSignupRejectsUnknownPolicy(t *testing.T) {
	if _, err := NormalizeSignup(Signup{Policy: "everyone"}); err == nil {
		t.Fatal("unknown policy was accepted")
	}
}
