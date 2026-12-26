// Package finding defines diagnostics emitted by AuthLint.
package finding

// Severity describes how strongly a finding should affect a validation result.
type Severity string

const (
	SeverityWarning Severity = "warning"
	SeverityFailure Severity = "failure"
)

// Finding is a stable, actionable diagnostic.
type Finding struct {
	Source      string   `json:"source,omitempty"`
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Message     string   `json:"message"`
	Why         string   `json:"why"`
	Remediation string   `json:"remediation"`
}
