package authzcheck

import (
	"testing"

	"github.com/authlint/authlint/internal/finding"
)

func TestCheckAcceptsRBACPolicy(t *testing.T) {
	findings := Check(Config{
		Model:       "rbac",
		DefaultRole: "viewer",
		Roles: []Role{
			{Name: "viewer", Permissions: []string{"users:read"}},
			{Name: "admin", Inherits: []string{"viewer"}, Permissions: []string{"users:write"}},
		},
		Assignments: []Assignment{{Subject: "service-a", Roles: []string{"viewer"}}},
	})
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestCheckReportsBrokenRBACPolicy(t *testing.T) {
	findings := Check(Config{
		DefaultRole: "missing",
		Roles: []Role{
			{Name: "admin", Permissions: []string{"*", "*"}, Inherits: []string{"admin"}},
			{Name: "admin", Permissions: []string{}},
		},
		Assignments: []Assignment{{Subject: "service-a", Roles: []string{"missing"}}},
	})
	for _, rule := range []string{"AUTHZ002", "AUTHZ004", "AUTHZ006", "AUTHZ007", "AUTHZ008", "AUTHZ010"} {
		if !hasRule(findings, rule) {
			t.Fatalf("missing %s in %+v", rule, findings)
		}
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
