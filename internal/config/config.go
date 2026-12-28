// Package config loads and validates AuthLint policy configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
)

// SchemaURL is the canonical JSON Schema for JWT policy files.
const SchemaURL = "https://raw.githubusercontent.com/authlint/authlint/main/schemas/authlint.schema.json"

// Config describes the policy used to validate a JWT.
// JSON is used in v0.1 to keep the configuration format dependency-free and
// deterministic. A future format can map into this model without changing
// validation semantics.
type Config struct {
	Schema       string         `json:"$schema,omitempty"`
	Issuer       string         `json:"issuer"`
	Audiences    []string       `json:"audiences"`
	JWKSFile     string         `json:"jwks_file"`
	JWKSURL      string         `json:"jwks_url"`
	AllowedAlgs  []string       `json:"allowed_algorithms"`
	Required     RequiredClaims `json:"required"`
	ClockSkewSec int64          `json:"clock_skew_seconds"`
}

type RequiredClaims struct {
	Expiration bool `json:"exp"`
	Issuer     bool `json:"iss"`
	Audience   bool `json:"aud"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Save writes a validated policy as readable, deterministic JSON.
func Save(path string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

func (c Config) Validate() error {
	if c.ClockSkewSec < 0 {
		return errors.New("clock_skew_seconds must not be negative")
	}
	if c.JWKSFile != "" && c.JWKSURL != "" {
		return errors.New("configure only one of jwks_file or jwks_url")
	}
	if c.JWKSURL != "" {
		if err := validateJWKSURL(c.JWKSURL); err != nil {
			return err
		}
	}
	if c.Required.Issuer && c.Issuer == "" {
		return errors.New("required issuer validation needs issuer")
	}
	if c.Required.Audience && len(c.Audiences) == 0 {
		return errors.New("required audience validation needs at least one audience")
	}
	return nil
}

func validateJWKSURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("jwks_url must be an absolute URL without query or fragment")
	}
	if parsed.Scheme != "https" && !isLoopback(parsed.Hostname()) {
		return errors.New("jwks_url must use HTTPS unless it targets localhost or loopback")
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
