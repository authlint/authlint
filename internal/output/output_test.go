package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authlint/authlint/internal/finding"
)

func TestTerminalWithSuccessUsesPolicyMessage(t *testing.T) {
	var output bytes.Buffer
	TerminalWithSuccess(&output, nil, "OAuth policy passed AuthLint validation")
	if got := output.String(); got != "✓ OAuth policy passed AuthLint validation\n" {
		t.Fatalf("unexpected output: %q", got)
	}
}

func TestSARIFFileWritesActionableReportWithoutToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.sarif")
	findings := []finding.Finding{{
		RuleID: "JWT002", Severity: finding.SeverityFailure,
		Title: "Signature validation failed", Message: "The signature is invalid.",
		Why: "An invalid signature cannot be trusted.", Remediation: "Use the correct JWKS.",
	}}
	if err := SARIFFile(path, findings); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report sarifReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != "2.1.0" || len(report.Runs) != 1 || len(report.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF shape: %+v", report)
	}
	result := report.Runs[0].Results[0]
	if result.RuleID != "JWT002" || result.Level != "error" || result.Props["why"] == "" || len(result.Locations) != 1 || result.Locations[0].PhysicalLocation.ArtifactLocation.URI != "authlint-identity" {
		t.Fatalf("unexpected SARIF result: %+v", result)
	}
	if len(report.Runs[0].Tool.Driver.Rules) != 1 || report.Runs[0].Tool.Driver.Rules[0].HelpURI != "https://authlint.dev/rules#JWT002" {
		t.Fatalf("SARIF rule is missing the catalog help URI: %+v", report.Runs[0].Tool.Driver.Rules)
	}
	if strings.Contains(string(data), "eyJ") {
		t.Fatal("SARIF must not contain token material")
	}
}

func TestJSONIncludesRuleDocumentationURL(t *testing.T) {
	var output bytes.Buffer
	findings := []finding.Finding{{RuleID: "JWT005", Severity: finding.SeverityFailure, Title: "Unsecured algorithm is forbidden"}}
	if err := JSON(&output, findings); err != nil {
		t.Fatal(err)
	}
	var results []struct {
		RuleID           string `json:"rule_id"`
		DocumentationURL string `json:"documentation_url"`
	}
	if err := json.Unmarshal(output.Bytes(), &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].RuleID != "JWT005" || results[0].DocumentationURL != "https://authlint.dev/rules#JWT005" {
		t.Fatalf("unexpected JSON documentation link: %+v", results)
	}
}
