package jwtcheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/finding"
	"github.com/golang-jwt/jwt/v5"
)

func TestValidateProviderShapedRS256Token(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "provider-key-1"
	tokenString, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
	data, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "provider-key-1", "alg": "RS256", "use": "sig", "n": n, "e": e,
	}}})
	if err := os.WriteFile(jwksPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := Validate(tokenString, config.Config{Issuer: "https://issuer.example", Audiences: []string{"authlint"}, JWKSFile: jwksPath, Required: config.RequiredClaims{Expiration: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateSignedES256Token(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	jwksPath := writeECJWKS(t, key)
	findings, err := Validate(token, config.Config{
		Issuer:      "https://issuer.example",
		Audiences:   []string{"authlint"},
		JWKSFile:    jwksPath,
		AllowedAlgs: []string{"ES256"},
		Required:    config.RequiredClaims{Expiration: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateSelectsKeyByKID(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "current"
	tokenString, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	writeRSAJWKS(t, jwksPath, map[string]*rsa.PublicKey{
		"old":     &key.PublicKey,
		"current": &key.PublicKey,
	})
	findings, err := Validate(tokenString, config.Config{
		Issuer:    "https://issuer.example",
		Audiences: []string{"authlint"},
		JWKSFile:  jwksPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateReportsMissingSigningKeyByKID(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"aud": "authlint",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "missing-key"
	tokenString, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	writeRSAJWKS(t, jwksPath, map[string]*rsa.PublicKey{
		"old-key":     &key.PublicKey,
		"current-key": &key.PublicKey,
	})
	findings, err := Validate(tokenString, config.Config{
		Issuer:    "https://issuer.example",
		Audiences: []string{"authlint"},
		JWKSFile:  jwksPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT012" || findings[0].Severity != finding.SeverityFailure {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if !strings.Contains(findings[0].Message, "missing-key") {
		t.Fatalf("finding does not identify missing kid: %+v", findings[0])
	}
}

func TestLoadKeysParsesSanitizedProviderFixtures(t *testing.T) {
	cases := []struct {
		name string
		path string
		want int
	}{
		{name: "rsa rotation", path: "testdata/providers/rsa-rotation/jwks.json", want: 2},
		{name: "ec p256", path: "testdata/providers/ec-p256/jwks.json", want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := loadKeys(config.Config{JWKSFile: tc.path})
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != tc.want {
				t.Fatalf("got %d keys, want %d", len(keys), tc.want)
			}
		})
	}
}

func TestValidateProviderShapedMixedAlgorithmRotation(t *testing.T) {
	const fixture = "testdata/providers/mixed-rsa-ec-rotation/jwks.json"
	const previousKID = "rotation-rsa-previous"
	const currentKID = "rotation-ec-current"

	// The committed fixture contains public synthetic keys only. Check its
	// actual curves and key IDs before substituting a freshly generated public
	// key for the successful signature test.
	keys, err := loadKeys(config.Config{JWKSFile: fixture})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}
	if _, ok := keys[previousKID].(*rsa.PublicKey); !ok {
		t.Fatal("previous key is not RSA")
	}
	current, ok := keys[currentKID].(*ecdsa.PublicKey)
	if !ok || current.Curve != elliptic.P384() || !current.Curve.IsOnCurve(current.X, current.Y) {
		t.Fatal("current key is not a valid P-384 public key")
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	for _, entry := range set.Keys {
		if entry["kid"] == currentKID {
			entry["x"] = base64.RawURLEncoding.EncodeToString(key.PublicKey.X.FillBytes(make([]byte, 48)))
			entry["y"] = base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.FillBytes(make([]byte, 48)))
		}
	}
	data, err = json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwksPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		Issuer:      "https://issuer.example",
		Audiences:   []string{"authlint"},
		JWKSFile:    jwksPath,
		AllowedAlgs: []string{"RS256", "ES384"},
		Required:    config.RequiredClaims{Expiration: true},
	}
	cases := []struct {
		name, kid, want string
	}{
		{name: "current EC key", kid: currentKID},
		{name: "previous RSA key cannot verify EC signature", kid: previousKID, want: "JWT002"},
		{name: "unknown key is not accepted", kid: "rotation-unknown", want: "JWT012"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodES384, jwt.MapClaims{
				"iss": cfg.Issuer,
				"aud": cfg.Audiences[0],
				"exp": time.Now().Add(time.Hour).Unix(),
			})
			token.Header["kid"] = tc.kid
			encoded, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			findings, err := Validate(encoded, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
			} else if len(findings) != 1 || findings[0].RuleID != tc.want || findings[0].Severity != finding.SeverityFailure {
				t.Fatalf("expected failure %s, got %+v", tc.want, findings)
			}
		})
	}
}

func TestLoadKeysRejectsJWKSRedirects(t *testing.T) {
	var targetRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redirect.Close()

	_, err := loadKeys(config.Config{JWKSURL: redirect.URL})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected redirect to be rejected, got %v", err)
	}
	if got := targetRequests.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests", got)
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

func TestValidateReportsExpiredToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := signedToken(t, key, jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})
	findings, err := Validate(token, config.Config{JWKSFile: writeJWKS(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT007" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateReportsInvalidIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := signedToken(t, key, jwt.MapClaims{"iss": "wrong", "exp": time.Now().Add(time.Hour).Unix()})
	findings, err := Validate(token, config.Config{Issuer: "expected", JWKSFile: writeJWKS(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT008" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateReportsInvalidAudience(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := signedToken(t, key, jwt.MapClaims{"aud": "wrong", "exp": time.Now().Add(time.Hour).Unix()})
	findings, err := Validate(token, config.Config{Audiences: []string{"expected"}, JWKSFile: writeJWKS(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "JWT009" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestValidateAcceptsConfiguredAudienceInArrayClaim(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := signedToken(t, key, jwt.MapClaims{
		"aud": []string{"unrelated-service", "expected"},
		"iss": "https://issuer.example",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	findings, err := Validate(token, config.Config{
		Issuer:    "https://issuer.example",
		Audiences: []string{"expected"},
		JWKSFile:  writeJWKS(t, key),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func signedToken(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func writeJWKS(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jwks.json")
	writeRSAJWKS(t, path, map[string]*rsa.PublicKey{"": &key.PublicKey})
	return path
}

func writeRSAJWKS(t *testing.T, path string, keys map[string]*rsa.PublicKey) {
	t.Helper()
	entries := make([]map[string]string, 0, len(keys))
	for kid, key := range keys {
		entries = append(entries, map[string]string{
			"kty": "RSA",
			"kid": kid,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		})
	}
	data, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeECJWKS(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jwks.json")
	data, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC",
		"kid": "",
		"alg": "ES256",
		"use": "sig",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(key.PublicKey.X.Bytes()),
		"y":   base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
