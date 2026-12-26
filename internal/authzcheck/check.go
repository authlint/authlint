// Package authzcheck validates framework-agnostic RBAC policies.
package authzcheck

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/authlint/authlint/internal/finding"
)

type Config struct {
	Model       string       `json:"model"`
	DefaultRole string       `json:"default_role"`
	Roles       []Role       `json:"roles"`
	Assignments []Assignment `json:"assignments"`
}

type Role struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Inherits    []string `json:"inherits"`
}

type Assignment struct {
	Subject string   `json:"subject"`
	Roles   []string `json:"roles"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read authorization config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse authorization config: %w", err)
	}
	return cfg, nil
}

func Check(cfg Config) []finding.Finding {
	findings := make([]finding.Finding, 0)
	roles := make(map[string]Role, len(cfg.Roles))
	for _, role := range cfg.Roles {
		if role.Name == "" {
			findings = append(findings, failure("AUTHZ001", "Role has no name", "A role entry has an empty name.", "Unnamed roles cannot be assigned or reviewed reliably.", "Give every role a unique, descriptive name."))
			continue
		}
		if _, exists := roles[role.Name]; exists {
			findings = append(findings, failure("AUTHZ002", "Duplicate role name", fmt.Sprintf("The role %q is defined more than once.", role.Name), "Duplicate definitions make the effective permission set ambiguous.", "Define each role exactly once."))
			continue
		}
		roles[role.Name] = role
		findings = append(findings, roleFindings(role)...)
	}
	if cfg.DefaultRole != "" {
		if _, exists := roles[cfg.DefaultRole]; !exists {
			findings = append(findings, failure("AUTHZ007", "Default role does not exist", fmt.Sprintf("default_role %q is not defined.", cfg.DefaultRole), "A missing default role can produce inconsistent or fail-open authorization behavior.", "Set default_role to a defined role or remove the default."))
		}
	}
	for _, role := range cfg.Roles {
		for _, inherited := range role.Inherits {
			if _, exists := roles[inherited]; !exists {
				findings = append(findings, failure("AUTHZ005", "Inherited role does not exist", fmt.Sprintf("Role %q inherits from unknown role %q.", role.Name, inherited), "The effective permissions cannot be determined when inheritance references a missing role.", "Define the inherited role or remove the reference."))
			}
		}
	}
	for _, role := range cfg.Roles {
		if hasCycle(role.Name, roles, map[string]bool{}, map[string]bool{}) {
			findings = append(findings, failure("AUTHZ006", "Role inheritance cycle", fmt.Sprintf("Role %q participates in an inheritance cycle.", role.Name), "Cycles make effective permissions ambiguous and can cause authorization implementations to recurse indefinitely.", "Make role inheritance a directed acyclic graph."))
		}
	}
	for _, assignment := range cfg.Assignments {
		if assignment.Subject == "" || len(assignment.Roles) == 0 {
			findings = append(findings, warning("AUTHZ009", "Incomplete role assignment", "An assignment has no subject or role.", "Incomplete assignments are difficult to audit and may be ignored inconsistently.", "Provide a subject and at least one defined role."))
		}
		for _, role := range assignment.Roles {
			if _, exists := roles[role]; !exists {
				findings = append(findings, failure("AUTHZ008", "Assigned role does not exist", fmt.Sprintf("Subject %q is assigned unknown role %q.", assignment.Subject, role), "An assignment to an unknown role cannot produce a predictable authorization decision.", "Assign only roles defined in this policy."))
			}
		}
	}
	return findings
}

func roleFindings(role Role) []finding.Finding {
	findings := make([]finding.Finding, 0)
	seen := make(map[string]bool, len(role.Permissions))
	for _, permission := range role.Permissions {
		if permission == "" {
			findings = append(findings, warning("AUTHZ003", "Empty permission", fmt.Sprintf("Role %q contains an empty permission.", role.Name), "Empty permissions are ambiguous and may be interpreted differently by policy engines.", "Remove the empty permission or replace it with an explicit action."))
		}
		if seen[permission] {
			findings = append(findings, warning("AUTHZ004", "Duplicate permission", fmt.Sprintf("Role %q repeats permission %q.", role.Name, permission), "Duplicate entries add noise and can hide mistakes during review.", "List each permission once."))
		}
		seen[permission] = true
		if strings.Contains(permission, "*") {
			findings = append(findings, warning("AUTHZ010", "Wildcard permission", fmt.Sprintf("Role %q grants wildcard permission %q.", role.Name, permission), "Broad permissions increase the impact of an assignment mistake or compromised identity.", "Prefer explicit resource and action permissions."))
		}
	}
	if len(role.Permissions) == 0 && len(role.Inherits) == 0 {
		findings = append(findings, warning("AUTHZ011", "Role grants no permissions", fmt.Sprintf("Role %q has no permissions or inherited roles.", role.Name), "Dead roles increase policy complexity and can confuse reviewers.", "Remove the role or grant explicit permissions."))
	}
	return findings
}

func hasCycle(name string, roles map[string]Role, visiting, visited map[string]bool) bool {
	if visiting[name] {
		return true
	}
	if visited[name] {
		return false
	}
	role, exists := roles[name]
	if !exists {
		return false
	}
	visiting[name] = true
	for _, inherited := range role.Inherits {
		if hasCycle(inherited, roles, visiting, visited) {
			return true
		}
	}
	delete(visiting, name)
	visited[name] = true
	return false
}

func failure(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityFailure, Title: title, Message: message, Why: why, Remediation: remediation}
}

func warning(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityWarning, Title: title, Message: message, Why: why, Remediation: remediation}
}
