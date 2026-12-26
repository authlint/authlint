// Package oidcdiscovery resolves OpenID Connect provider metadata.
package oidcdiscovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const requestTimeout = 10 * time.Second

// Metadata is the trusted subset of an OpenID Provider configuration document
// that AuthLint uses for validation.
type Metadata struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// Discover fetches and validates an OpenID Provider configuration document.
// The returned issuer and JWKS URI are safe to pass into JWT validation.
func Discover(issuer string) (string, error) {
	document, err := Inspect(issuer)
	if err != nil {
		return "", err
	}
	return document.JWKSURI, nil
}

// Inspect fetches and validates an OpenID Provider configuration document.
// It intentionally returns only metadata that has passed AuthLint's trust
// boundary checks; it does not infer trust from the document's issuer value.
func Inspect(issuer string) (Metadata, error) {
	issuer = strings.TrimSpace(issuer)
	if _, err := parseIssuer(issuer); err != nil {
		return Metadata{}, err
	}
	discoveryURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	client := &http.Client{
		Timeout: requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(discoveryURL)
	if err != nil {
		return Metadata{}, fmt.Errorf("fetch OIDC discovery: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Metadata{}, fmt.Errorf("OIDC discovery returned HTTP %d", response.StatusCode)
	}
	var document Metadata
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		return Metadata{}, fmt.Errorf("parse OIDC discovery: %w", err)
	}
	if document.Issuer == "" {
		return Metadata{}, errors.New("OIDC discovery is missing issuer")
	}
	if document.Issuer != issuer {
		return Metadata{}, fmt.Errorf("OIDC discovery issuer %q does not match requested issuer %q", document.Issuer, issuer)
	}
	if document.JWKSURI == "" {
		return Metadata{}, errors.New("OIDC discovery is missing jwks_uri")
	}
	if err := validateJWKSURI(document.JWKSURI); err != nil {
		return Metadata{}, err
	}
	return document, nil
}

func parseIssuer(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("issuer must be an absolute URL without query or fragment")
	}
	if parsed.Scheme != "https" && !isLoopback(parsed.Hostname()) {
		return nil, errors.New("issuer must use HTTPS unless it targets localhost or loopback")
	}
	return parsed, nil
}

func validateJWKSURI(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("discovered jwks_uri must be an absolute URL without query or fragment")
	}
	if parsed.Scheme != "https" && !isLoopback(parsed.Hostname()) {
		return errors.New("discovered jwks_uri must use HTTPS unless it targets localhost or loopback")
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
