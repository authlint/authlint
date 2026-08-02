// Package output renders AuthLint findings.
package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/authlint/authlint/internal/finding"
)

func JSON(w io.Writer, findings []finding.Finding) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(findings)
}

func Terminal(w io.Writer, findings []finding.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "✓ JWT passed AuthLint validation")
		return
	}
	for _, item := range findings {
		fmt.Fprintf(w, "%s %s %s\n", marker(item.Severity), item.RuleID, item.Title)
		fmt.Fprintf(w, "  What: %s\n  Why:  %s\n  Fix:  %s\n", item.Message, item.Why, item.Remediation)
	}
}

func marker(severity finding.Severity) string {
	if severity == finding.SeverityFailure {
		return "✗"
	}
	return "!"
}
