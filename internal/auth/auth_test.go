package auth

import (
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	token, err := Sign("test-secret", "user-1", "org-1", "Owner", []string{"server.read"}, time.Minute)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	claims, err := Verify(token, "test-secret")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if claims.UserID != "user-1" || claims.OrgID != "org-1" || claims.Role != "Owner" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestVerifyRejectsWrongSecret(t *testing.T) {
	token, err := Sign("test-secret", "user-1", "org-1", "Owner", nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, "wrong-secret"); err == nil {
		t.Fatal("Verify() accepted token signed by a different secret")
	}
}

func TestSignForSessionIncludesSessionID(t *testing.T) {
	token, err := SignForSession("test-secret", "user-1", "org-1", "session-1", "Owner",
		[]string{"server.read"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(token, "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	if claims.SessionID != "session-1" {
		t.Fatalf("session ID claim = %q, want session-1", claims.SessionID)
	}
	if _, err := SignForSession("test-secret", "user-1", "org-1", "", "Owner", nil, time.Minute); err == nil {
		t.Fatal("SignForSession accepted an empty session ID")
	}
}
