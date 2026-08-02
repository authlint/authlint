package config

import "testing"

func TestValidateRejectsTwoKeySources(t *testing.T) {
	cfg := Config{JWKSFile: "keys.json", JWKSURL: "https://example.test/.well-known/jwks.json"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected key source conflict")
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
