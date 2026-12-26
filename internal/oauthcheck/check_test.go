package oauthcheck

import (
	"testing"

	"github.com/authlint/authlint/internal/finding"
)

func TestCheckAcceptsSecureAuthorizationCodePublicClient(t *testing.T) {
	findings := Check(Config{
		AuthorizationEndpoint: "https://idp.example/authorize",
		TokenEndpoint:         "https://idp.example/token",
		RedirectURIs:          []string{"https://app.example/callback"},
		ResponseTypes:         []string{"code"},
		GrantTypes:            []string{"authorization_code"},
		ClientType:            "public",
		PKCE:                  PKCE{Required: true, Methods: []string{"S256"}},
	})
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestCheckReportsHighRiskOAuthSettings(t *testing.T) {
	findings := Check(Config{
		AuthorizationEndpoint:   "http://idp.example/authorize",
		TokenEndpoint:           "http://idp.example/token",
		RedirectURIs:            []string{"https://*.example/callback", "http://app.example/callback#token"},
		ResponseTypes:           []string{"token"},
		GrantTypes:              []string{"password"},
		ClientType:              "public",
		TokenEndpointAuthMethod: "none",
	})
	if !hasRule(findings, "OAUTH002") || !hasRule(findings, "OAUTH003") || !hasRule(findings, "OAUTH004") || !hasRule(findings, "OAUTH005") || !hasRule(findings, "OAUTH006") || !hasRule(findings, "OAUTH008") {
		t.Fatalf("missing expected findings: %+v", findings)
	}
}

func TestCheckRequiresAuthenticationForConfidentialClient(t *testing.T) {
	findings := Check(Config{ClientType: "confidential", TokenEndpoint: "https://idp.example/token"})
	if !hasRule(findings, "OAUTH010") {
		t.Fatalf("expected OAUTH010: %+v", findings)
	}
}

func hasRule(findings []finding.Finding, rule string) bool {
	for _, item := range findings {
		if item.RuleID == rule {
			return true
		}
	}
	return false
}
