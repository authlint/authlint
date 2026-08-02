package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authlint/authlint/internal/exitcode"
)

func TestRunRequiresExactlyOneTokenInput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--config", "policy.json"}, &stdout, &stderr); code != exitcode.ConfigurationError {
		t.Fatalf("got exit code %d", code)
	}
	if !strings.Contains(stderr.String(), "exactly one") {
		t.Fatalf("unexpected error: %q", stderr.String())
	}
}

func TestRunPrintsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != exitcode.Success {
		t.Fatalf("got exit code %d", code)
	}
	if strings.TrimSpace(stdout.String()) != version {
		t.Fatalf("got version %q", stdout.String())
	}
}

func TestRunRendersJSONAndReturnsFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--token", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ.",
		"--config", configPath,
		"--json",
	}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "JWT005"`) {
		t.Fatalf("unexpected JSON output: %s", stdout.String())
	}
}
