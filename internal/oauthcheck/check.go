// Package oauthcheck validates framework-agnostic OAuth client policy.
package oauthcheck

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/authlint/authlint/internal/finding"
)

type Config struct {
	AuthorizationEndpoint   string   `json:"authorization_endpoint"`
	TokenEndpoint           string   `json:"token_endpoint"`
	RedirectURIs            []string `json:"redirect_uris"`
	ResponseTypes           []string `json:"response_types"`
	GrantTypes              []string `json:"grant_types"`
	ClientType              string   `json:"client_type"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	PKCE                    PKCE     `json:"pkce"`
}

type PKCE struct {
	Required bool     `json:"required"`
	Methods  []string `json:"methods"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read OAuth config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse OAuth config: %w", err)
	}
	return cfg, nil
}

func Check(cfg Config) []finding.Finding {
	findings := make([]finding.Finding, 0)
	findings = append(findings, endpointFinding("authorization_endpoint", cfg.AuthorizationEndpoint)...)
	findings = append(findings, endpointFinding("token_endpoint", cfg.TokenEndpoint)...)
	for _, redirect := range cfg.RedirectURIs {
		findings = append(findings, redirectFindings(redirect)...)
	}
	if contains(cfg.ResponseTypes, "token") || contains(cfg.ResponseTypes, "id_token") {
		findings = append(findings, failure("OAUTH005", "Implicit response type is enabled", "The configuration can return tokens from the authorization response.", "Front-channel tokens can leak through browser history, referrers, or injected responses.", "Use the authorization code response type and redeem tokens at the token endpoint."))
	}
	if contains(cfg.GrantTypes, "password") || contains(cfg.GrantTypes, "implicit") {
		findings = append(findings, failure("OAUTH006", "Deprecated grant type is enabled", "The configuration enables an implicit or resource-owner-password grant.", "These grants expose tokens or user credentials in flows that are difficult to protect.", "Use authorization_code with PKCE instead."))
	}
	if len(cfg.ResponseTypes) > 0 && !contains(cfg.ResponseTypes, "code") {
		findings = append(findings, warning("OAUTH007", "Authorization code flow is not configured", "The response_types list does not include code.", "Authorization code flow keeps access tokens out of the browser front channel.", "Prefer response_types containing code."))
	}
	if strings.EqualFold(cfg.ClientType, "public") {
		if !cfg.PKCE.Required {
			findings = append(findings, failure("OAUTH008", "PKCE is not required for a public client", "The policy does not require Proof Key for Code Exchange.", "Public clients cannot safely store a client secret, so PKCE binds the authorization request to the token exchange.", "Set pkce.required to true and support S256."))
		}
	}
	if cfg.PKCE.Required && !contains(cfg.PKCE.Methods, "S256") {
		findings = append(findings, failure("OAUTH009", "PKCE S256 is not enabled", "PKCE is required but S256 is not listed as a supported method.", "S256 protects the verifier without exposing it in the authorization request.", "Enable the S256 code challenge method."))
	}
	if strings.EqualFold(cfg.ClientType, "confidential") && (cfg.TokenEndpointAuthMethod == "" || cfg.TokenEndpointAuthMethod == "none") {
		findings = append(findings, failure("OAUTH010", "Confidential client has no token endpoint authentication", "The client is marked confidential but does not authenticate at the token endpoint.", "A confidential client must prove its identity when redeeming authorization codes.", "Configure an approved token endpoint authentication method."))
	}
	return findings
}

func endpointFinding(name, value string) []finding.Finding {
	if value == "" {
		return []finding.Finding{warning("OAUTH001", "OAuth endpoint is not configured", fmt.Sprintf("%s is empty.", name), "Missing endpoint configuration prevents a reliable security review.", "Configure the provider's HTTPS endpoint explicitly.")}
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && !isLoopback(parsed.Hostname())) {
		return []finding.Finding{failure("OAUTH002", "OAuth endpoint is not HTTPS", fmt.Sprintf("%s is %q.", name, value), "Credentials and authorization responses must not traverse an untrusted cleartext endpoint.", "Use an HTTPS endpoint; allow HTTP only for localhost development.")}
	}
	return nil
}

func redirectFindings(value string) []finding.Finding {
	findings := make([]finding.Finding, 0)
	if strings.Contains(value, "*") {
		findings = append(findings, failure("OAUTH003", "Wildcard redirect URI", fmt.Sprintf("The redirect URI %q contains a wildcard.", value), "A wildcard can let an attacker redirect authorization responses to an untrusted location.", "Register exact redirect URIs only."))
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || strings.Contains(value, "#") {
		findings = append(findings, failure("OAUTH004", "Invalid redirect URI", fmt.Sprintf("The redirect URI %q is invalid or contains a fragment.", value), "Fragments are handled by the browser and can expose authorization response data outside the intended callback.", "Use an exact redirect URI without a fragment."))
		return findings
	}
	if parsed.Scheme == "http" && !isLoopback(parsed.Hostname()) {
		findings = append(findings, failure("OAUTH002", "Redirect URI is not HTTPS", fmt.Sprintf("The redirect URI %q uses cleartext HTTP.", value), "An intercepted authorization response can expose codes or tokens.", "Use HTTPS or a loopback redirect for native development."))
	}
	return findings
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func failure(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityFailure, Title: title, Message: message, Why: why, Remediation: remediation}
}

func warning(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityWarning, Title: title, Message: message, Why: why, Remediation: remediation}
}
