// Package bundle runs multiple explicit AuthLint policy checks.
package bundle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/authlint/authlint/internal/authzcheck"
	"github.com/authlint/authlint/internal/finding"
	"github.com/authlint/authlint/internal/oauthcheck"
	"github.com/authlint/authlint/internal/sessioncheck"
)

// Manifest describes the policy files to check. Paths are resolved relative to
// the manifest, which makes bundles portable between local and CI runs.
type Manifest struct {
	Checks  []Check `json:"checks"`
	baseDir string
}

// Check identifies one explicit policy file and its checker.
type Check struct {
	Type   string `json:"type"`
	Config string `json:"config"`
}

// Result contains findings for one bundle entry.
type Result struct {
	Check    Check
	Findings []finding.Finding
}

// Load reads and validates a bundle manifest.
func Load(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read bundle: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse bundle: %w", err)
	}
	manifest.baseDir = filepath.Dir(path)
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate checks the bundle shape without reading its referenced policies.
func (m Manifest) Validate() error {
	if len(m.Checks) == 0 {
		return fmt.Errorf("bundle must contain at least one check")
	}
	for index, check := range m.Checks {
		if check.Type != "oauth" && check.Type != "authz" && check.Type != "session" {
			return fmt.Errorf("bundle check %d has unsupported type %q; use oauth, authz, or session", index+1, check.Type)
		}
		if check.Config == "" {
			return fmt.Errorf("bundle check %d (%s) requires a config path", index+1, check.Type)
		}
	}
	return nil
}

// Run executes every check in order. It stops on the first configuration or
// policy-file error so CI cannot silently skip a requested check.
func Run(manifest Manifest) ([]Result, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(manifest.Checks))
	for index, check := range manifest.Checks {
		path := check.Config
		if !filepath.IsAbs(path) {
			path = filepath.Join(manifest.baseDir, path)
		}
		var findings []finding.Finding
		var err error
		switch check.Type {
		case "oauth":
			var cfg oauthcheck.Config
			cfg, err = oauthcheck.Load(path)
			if err == nil {
				findings = oauthcheck.Check(cfg)
			}
		case "authz":
			var cfg authzcheck.Config
			cfg, err = authzcheck.Load(path)
			if err == nil {
				findings = authzcheck.Check(cfg)
			}
		case "session":
			var cfg sessioncheck.Config
			cfg, err = sessioncheck.Load(path)
			if err == nil {
				findings = sessioncheck.Check(cfg)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("bundle check %d (%s): %w", index+1, check.Type, err)
		}
		for i := range findings {
			findings[i].Source = check.Config
		}
		results = append(results, Result{Check: check, Findings: findings})
	}
	return results, nil
}
