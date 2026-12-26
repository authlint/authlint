package sessioncheck

import (
	"testing"

	"github.com/authlint/authlint/internal/finding"
)

func TestCheckAcceptsSecureSessionPolicy(t *testing.T) {
	findings := Check(Config{
		Cookie: Cookie{Secure: true, HTTPOnly: true, SameSite: "Lax"},
		Session: Session{
			IdleTimeoutSeconds: 1800, AbsoluteTimeoutSeconds: 28800,
			RotateOnLogin: true, RotateOnPrivilegeChange: true, InvalidateOnLogout: true,
		},
		CSRF: CSRF{Required: true},
	})
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestCheckReportsWeakSessionPolicy(t *testing.T) {
	findings := Check(Config{
		Cookie:  Cookie{SameSite: "None", Domain: ".example.com"},
		Session: Session{IdleTimeoutSeconds: 7200, AbsoluteTimeoutSeconds: 60},
	})
	for _, rule := range []string{"SESSION001", "SESSION002", "SESSION004", "SESSION005", "SESSION006", "SESSION008", "SESSION009", "SESSION010", "SESSION011", "SESSION012"} {
		if !hasRule(findings, rule) {
			t.Fatalf("missing %s in %+v", rule, findings)
		}
	}
	if !hasRule(Check(Config{}), "SESSION007") {
		t.Fatal("expected missing absolute timeout finding")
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
