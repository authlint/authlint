package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndRunResolvesConfigPathsRelativeToManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oauth.json"), []byte(`{"authorization_endpoint":"https://idp.example/authorize","token_endpoint":"https://idp.example/token","redirect_uris":["https://app.example/callback"],"response_types":["code"],"grant_types":["authorization_code"],"client_type":"public","pkce":{"required":true,"methods":["S256"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(manifestPath, []byte(`{"checks":[{"type":"oauth","config":"oauth.json"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	manifest, err := Load(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	results, err := Run(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || len(results[0].Findings) != 0 {
		t.Fatalf("unexpected bundle results: %+v", results)
	}
}

func TestRunAnnotatesFindingsWithManifestPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "session.json"), []byte(`{"cookie":{"secure":false},"session":{},"csrf":{"required":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(manifestPath, []byte(`{"checks":[{"type":"session","config":"session.json"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	manifest, err := Load(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	results, err := Run(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || len(results[0].Findings) == 0 {
		t.Fatalf("expected session findings: %+v", results)
	}
	if results[0].Findings[0].Source != "session.json" {
		t.Fatalf("got source %q", results[0].Findings[0].Source)
	}
}

func TestValidateRejectsUnsupportedCheck(t *testing.T) {
	err := (Manifest{Checks: []Check{{Type: "jwt", Config: "authlint.json"}}}).Validate()
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("unexpected error: %v", err)
	}
}
