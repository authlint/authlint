package jwtcheck

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/finding"
	"github.com/golang-jwt/jwt/v5"
)

func TestValidateSignedRS256Token(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
	data, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "", "n": n, "e": e}}})
	if err := os.WriteFile(jwksPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := Validate(token, config.Config{Issuer: "https://issuer.example", Audiences: []string{"authlint"}, JWKSFile: jwksPath, Required: config.RequiredClaims{Expiration: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateRejectsNone(t *testing.T) {
	token := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ."
	findings, err := Validate(token, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT005" || findings[0].Severity != finding.SeverityFailure {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateReportsMissingExpirationAsWarning(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := writeJWKS(t, key)
	findings, err := Validate(token, config.Config{JWKSFile: jwksPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT010" || findings[0].Severity != finding.SeverityWarning {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateReportsExcessiveClockSkew(t *testing.T) {
	findings, err := Validate("not-used", config.Config{ClockSkewSec: 301})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT011" || findings[0].Severity != finding.SeverityWarning {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func writeJWKS(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jwks.json")
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
	data, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "", "n": n, "e": e}}})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
