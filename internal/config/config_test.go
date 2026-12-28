package config

import "testing"

func TestValidateRejectsTwoKeySources(t *testing.T) {
	cfg := Config{JWKSFile: "keys.json", JWKSURL: "https://example.test/.well-known/jwks.json"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected key source conflict")
	}
}

func TestValidateRejectsRemoteHTTPJWKSURL(t *testing.T) {
	if err := (Config{JWKSURL: "http://issuer.example/keys"}).Validate(); err == nil {
		t.Fatal("expected remote HTTP JWKS URL to be rejected")
	}
}

func TestValidateAllowsLoopbackHTTPJWKSURL(t *testing.T) {
	if err := (Config{JWKSURL: "http://127.0.0.1:8080/keys"}).Validate(); err != nil {
		t.Fatalf("expected loopback HTTP JWKS URL to be allowed: %v", err)
	}
}

func TestValidateAllowsHTTPSJWKSURL(t *testing.T) {
	if err := (Config{JWKSURL: "https://issuer.example/keys"}).Validate(); err != nil {
		t.Fatalf("expected HTTPS JWKS URL to be allowed: %v", err)
	}
}

func TestValidateRejectsJWKSURLQuery(t *testing.T) {
	if err := (Config{JWKSURL: "https://issuer.example/keys?tenant=test"}).Validate(); err == nil {
		t.Fatal("expected JWKS URL query to be rejected")
	}
}

func TestValidateRejectsNegativeClockSkew(t *testing.T) {
	if err := (Config{ClockSkewSec: -1}).Validate(); err == nil {
		t.Fatal("expected negative clock skew to be rejected")
	}
}

func TestValidateRejectsRequiredIssuerWithoutExpectedIssuer(t *testing.T) {
	if err := (Config{Required: RequiredClaims{Issuer: true}}).Validate(); err == nil {
		t.Fatal("expected required issuer policy error")
	}
}

func TestValidateRejectsRequiredAudienceWithoutExpectedAudience(t *testing.T) {
	if err := (Config{Required: RequiredClaims{Audience: true}}).Validate(); err == nil {
		t.Fatal("expected required audience policy error")
	}
}
