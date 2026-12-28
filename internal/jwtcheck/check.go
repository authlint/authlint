// Package jwtcheck validates JWTs against AuthLint policy.
package jwtcheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/finding"
	"github.com/golang-jwt/jwt/v5"
)

var defaultAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}

const maxClockSkew = 5 * time.Minute

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type keyNotFoundError struct {
	kid string
}

func (e keyNotFoundError) Error() string {
	return fmt.Sprintf("no verification key found for kid %q", e.kid)
}

// Validate checks a JWT and returns actionable findings. A returned error is
// reserved for invalid AuthLint configuration or unavailable key material.
func Validate(tokenString string, cfg config.Config) ([]finding.Finding, error) {
	if time.Duration(cfg.ClockSkewSec)*time.Second > maxClockSkew {
		return []finding.Finding{warning("JWT011", "Excessive clock skew", fmt.Sprintf("The configured clock skew is %d seconds.", cfg.ClockSkewSec), "A large clock tolerance can extend token validity beyond the intended lifetime.", "Keep clock skew at or below 300 seconds and synchronize system clocks instead.")}, nil
	}
	algorithms := cfg.AllowedAlgs
	if len(algorithms) == 0 {
		algorithms = defaultAlgorithms
	}
	preview, _, err := new(jwt.Parser).ParseUnverified(tokenString, jwt.MapClaims{})
	if err != nil {
		return []finding.Finding{findingForError(err)}, nil
	}
	if preview.Method.Alg() == "none" {
		return []finding.Finding{failure("JWT005", "Unsecured algorithm is forbidden", "The token uses alg=none.", "An unsigned token provides no proof of who issued it or whether it was modified.", "Use a supported signing algorithm and configure its verification key.")}, nil
	}
	if !slices.Contains(algorithms, preview.Method.Alg()) {
		return []finding.Finding{failure("JWT006", "Unsupported signing algorithm", fmt.Sprintf("The token uses %s.", preview.Method.Alg()), "Accepting algorithms outside an explicit policy can weaken token verification.", "Configure an approved algorithm or issue the token with one of AuthLint's supported algorithms.")}, nil
	}
	keys, err := loadKeys(cfg)
	if err != nil {
		return nil, err
	}

	claims := jwt.MapClaims{}
	parserOptions := []jwt.ParserOption{
		jwt.WithValidMethods(algorithms),
		jwt.WithLeeway(time.Duration(cfg.ClockSkewSec) * time.Second),
		jwt.WithJSONNumber(),
	}
	if cfg.Required.Expiration {
		parserOptions = append(parserOptions, jwt.WithExpirationRequired())
	}
	for _, issuer := range []string{cfg.Issuer} {
		if issuer != "" {
			parserOptions = append(parserOptions, jwt.WithIssuer(issuer))
		}
	}
	for _, audience := range cfg.Audiences {
		parserOptions = append(parserOptions, jwt.WithAudience(audience))
	}

	tok, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, ok := keys[kid]
		if !ok && len(keys) == 1 {
			for _, candidate := range keys {
				key = candidate
				ok = true
			}
		}
		if !ok {
			return nil, keyNotFoundError{kid: kid}
		}
		return key, nil
	}, parserOptions...)

	if err != nil {
		return []finding.Finding{findingForError(err)}, nil
	}
	if !tok.Valid {
		return []finding.Finding{failure("JWT001", "JWT is invalid", "The token did not pass JWT validation.", "Invalid tokens must not be accepted for authentication or authorization.", "Fix the token, signing key, or validation policy before deploying it.")}, nil
	}

	findings := make([]finding.Finding, 0)
	if _, ok := claims["exp"]; !ok {
		findings = append(findings, warning("JWT010", "Missing expiration claim", "The token does not contain exp.", "A token without an expiration can remain valid indefinitely if it is otherwise accepted.", "Issue tokens with a bounded exp claim and require it in configuration."))
	}
	if _, ok := claims["iss"]; !ok {
		findings = append(findings, warning("JWT003", "Missing issuer claim", "The token does not contain iss.", "Without an issuer claim, a verifier cannot bind the token to an expected identity provider.", "Configure an expected issuer and require iss."))
	}
	if _, ok := claims["aud"]; !ok {
		findings = append(findings, warning("JWT004", "Missing audience claim", "The token does not contain aud.", "Without an audience claim, a token may be replayed against an unintended service.", "Configure an expected audience and require aud."))
	}
	return findings, nil
}

func loadKeys(cfg config.Config) (map[string]any, error) {
	if cfg.JWKSFile == "" && cfg.JWKSURL == "" {
		return nil, errors.New("no JWKS source configured")
	}
	var data []byte
	var err error
	if cfg.JWKSFile != "" {
		data, err = os.ReadFile(cfg.JWKSFile)
	} else {
		client := &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		var response *http.Response
		response, err = client.Get(cfg.JWKSURL)
		if err == nil {
			defer response.Body.Close()
			if response.StatusCode < 200 || response.StatusCode >= 300 {
				return nil, fmt.Errorf("JWKS request returned HTTP %d", response.StatusCode)
			}
			data, err = io.ReadAll(response.Body)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("load JWKS: %w", err)
	}
	var set jwkSet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	keys := make(map[string]any, len(set.Keys))
	for _, key := range set.Keys {
		parsed, err := parseJWK(key)
		if err != nil {
			return nil, err
		}
		keys[key.Kid] = parsed
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no keys")
	}
	return keys, nil
}

func parseJWK(key jwk) (any, error) {
	switch key.Kty {
	case "RSA":
		n, err := decodeInt(key.N)
		if err != nil {
			return nil, fmt.Errorf("parse RSA key %q: %w", key.Kid, err)
		}
		e, err := decodeInt(key.E)
		if err != nil {
			return nil, fmt.Errorf("parse RSA exponent %q: %w", key.Kid, err)
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[key.Crv]
		if curve == nil {
			return nil, fmt.Errorf("unsupported EC curve %q", key.Crv)
		}
		x, err := decodeInt(key.X)
		if err != nil {
			return nil, fmt.Errorf("parse EC x coordinate %q: %w", key.Kid, err)
		}
		y, err := decodeInt(key.Y)
		if err != nil {
			return nil, fmt.Errorf("parse EC y coordinate %q: %w", key.Kid, err)
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", key.Kty)
	}
}

func decodeInt(value string) (*big.Int, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(decoded), nil
}

func findingForError(err error) finding.Finding {
	switch {
	case errors.As(err, new(keyNotFoundError)):
		var missing keyNotFoundError
		if errors.As(err, &missing) {
			return failure("JWT012", "Signing key was not found", missing.Error(), "A token must be verified against a trusted key from the configured JWKS; accepting an unknown key would break the issuer trust boundary.", "Refresh the trusted JWKS, check the token's kid, or issue the token with a currently published signing key.")
		}
		return failure("JWT012", "Signing key was not found", err.Error(), "A token must be verified against a trusted key from the configured JWKS; accepting an unknown key would break the issuer trust boundary.", "Refresh the trusted JWKS, check the token's kid, or issue the token with a currently published signing key.")
	case errors.Is(err, jwt.ErrTokenExpired):
		return failure("JWT007", "Token is expired", err.Error(), "Expired tokens can allow stale credentials to remain usable.", "Issue a fresh token or correct the token lifetime and clock configuration.")
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return failure("JWT008", "Invalid issuer", err.Error(), "An unexpected issuer may indicate a token from the wrong identity provider.", "Set the expected issuer in configuration and issue tokens with that issuer.")
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return failure("JWT009", "Invalid audience", err.Error(), "A token for another service must not be accepted here.", "Set the expected audience in configuration and issue tokens for this service.")
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing):
		return failure("JWT010", "Required claim is missing", err.Error(), "Required claims bind a token to a bounded lifetime and intended identity context.", "Issue the missing claim and configure the corresponding validation policy.")
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return failure("JWT002", "Signature validation failed", err.Error(), "A token with an invalid signature cannot be trusted.", "Use the correct verification key and ensure the token was signed by the expected issuer.")
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return failure("JWT002", "Signature could not be verified", err.Error(), "A token that cannot be verified must not be trusted.", "Configure the correct JWKS source and key identifier.")
	default:
		return failure("JWT001", "JWT validation failed", err.Error(), "The token does not satisfy the configured validation policy.", "Review the token, configuration, and applicable AuthLint rule.")
	}
}

func failure(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityFailure, Title: title, Message: message, Why: why, Remediation: remediation}
}

func warning(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityWarning, Title: title, Message: message, Why: why, Remediation: remediation}
}
