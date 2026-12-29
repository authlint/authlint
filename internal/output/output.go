// Package output renders AuthLint findings.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/authlint/authlint/internal/finding"
)

func JSON(w io.Writer, findings []finding.Finding) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	results := make([]jsonFinding, 0, len(findings))
	for _, item := range findings {
		results = append(results, jsonFinding{
			Finding:          item,
			DocumentationURL: "https://authlint.dev/rules#" + item.RuleID,
		})
	}
	return encoder.Encode(results)
}

// jsonFinding adds a stable link to the public rule catalog without changing
// the internal finding model used by validators.
type jsonFinding struct {
	finding.Finding
	DocumentationURL string `json:"documentation_url"`
}

// JSONValue writes a structured non-finding result using the same stable JSON
// formatting as the findings output.
func JSONValue(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// SARIFFile writes findings in SARIF 2.1.0 format. The JWT itself is never
// included in the report.
func SARIFFile(path string, findings []finding.Finding) error {
	data, err := json.MarshalIndent(buildSARIF(findings), "", "  ")
	if err != nil {
		return fmt.Errorf("encode SARIF: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write SARIF: %w", err)
	}
	return nil
}

type sarifReport struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	FullDescription  sarifMessage `json:"fullDescription"`
	Help             sarifMessage `json:"help"`
	HelpURI          string       `json:"helpUri"`
}

type sarifResult struct {
	RuleID    string            `json:"ruleId"`
	Level     string            `json:"level"`
	Message   sarifMessage      `json:"message"`
	Locations []sarifLocation   `json:"locations"`
	Props     map[string]string `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func buildSARIF(findings []finding.Finding) sarifReport {
	rules := make([]sarifRule, 0, len(findings))
	results := make([]sarifResult, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, item := range findings {
		if _, ok := seen[item.RuleID]; !ok {
			rules = append(rules, sarifRule{
				ID:               item.RuleID,
				ShortDescription: sarifMessage{Text: item.Title},
				FullDescription:  sarifMessage{Text: item.Message},
				Help:             sarifMessage{Text: item.Remediation},
				HelpURI:          "https://authlint.dev/rules#" + item.RuleID,
			})
			seen[item.RuleID] = struct{}{}
		}
		level := "warning"
		if item.Severity == finding.SeverityFailure {
			level = "error"
		}
		results = append(results, sarifResult{
			RuleID:    item.RuleID,
			Level:     level,
			Message:   sarifMessage{Text: item.Message},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: "authlint-identity"}}}},
			Props: map[string]string{
				"why":         item.Why,
				"remediation": item.Remediation,
			},
		})
		if item.Source != "" {
			results[len(results)-1].Props["source"] = item.Source
		}
	}
	return sarifReport{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "AuthLint",
				InformationURI: "https://authlint.dev",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
}

func Terminal(w io.Writer, findings []finding.Finding) {
	TerminalWithSuccess(w, findings, "JWT passed AuthLint validation")
}

// TerminalWithSuccess renders findings and uses the supplied success message
// when the check produces no findings.
func TerminalWithSuccess(w io.Writer, findings []finding.Finding, successMessage string) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "✓", successMessage)
		return
	}
	for _, item := range findings {
		fmt.Fprintf(w, "%s %s %s\n", marker(item.Severity), item.RuleID, item.Title)
		if item.Source != "" {
			fmt.Fprintf(w, "  Source: %s\n", item.Source)
		}
		fmt.Fprintf(w, "  What: %s\n  Why:  %s\n  Fix:  %s\n", item.Message, item.Why, item.Remediation)
	}
}

func marker(severity finding.Severity) string {
	if severity == finding.SeverityFailure {
		return "✗"
	}
	return "!"
}
