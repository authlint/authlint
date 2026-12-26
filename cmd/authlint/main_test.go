package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authlint/authlint/internal/config"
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

func TestRunWritesSARIFAndReturnsFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	sarifPath := filepath.Join(dir, "results.sarif")
	if err := os.WriteFile(configPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--token", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ.",
		"--config", configPath, "--sarif", sarifPath,
	}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"ruleId": "JWT005"`) {
		t.Fatalf("unexpected SARIF output: %s", data)
	}
}

func TestRunInitNonInteractiveWritesConfig(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	var stdout, stderr bytes.Buffer
	code := runWithInput([]string{
		"init",
		"--non-interactive",
		"--output", outputPath,
		"--issuer", "https://issuer.example",
		"--audience", "api,admin",
		"--jwks-url", "https://issuer.example/keys",
		"--algorithms", "RS256,ES256",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	cfg, err := config.Load(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://issuer.example" || len(cfg.Audiences) != 2 || cfg.JWKSURL == "" {
		t.Fatalf("unexpected generated config: %+v", cfg)
	}
	if !cfg.Required.Expiration || !cfg.Required.Issuer || !cfg.Required.Audience {
		t.Fatalf("generated config did not require standard claims: %+v", cfg.Required)
	}
}

func TestRunInitRefusesOverwrite(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	if err := os.WriteFile(outputPath, []byte("existing\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runWithInput([]string{
		"init", "--non-interactive", "--output", outputPath,
		"--issuer", "https://issuer.example", "--audience", "api", "--jwks-file", "jwks.json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != exitcode.ConfigurationError {
		t.Fatalf("got exit code %d", code)
	}
	if !strings.Contains(stderr.String(), "--force") {
		t.Fatalf("unexpected error: %q", stderr.String())
	}
}

func TestRunInitPromptsForMissingValues(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	input := strings.NewReader("https://issuer.example\napi\nhttps://issuer.example/keys\n\n\n")
	var stdout, stderr bytes.Buffer
	code := runWithInput([]string{"init", "--output", outputPath}, input, &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Created") {
		t.Fatalf("unexpected output: %q", stdout.String())
	}
}
