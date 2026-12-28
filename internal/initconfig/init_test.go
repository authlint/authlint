package initconfig

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/exitcode"
)

func TestRunNonInteractiveWritesExpectedPolicy(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	var stdout, stderr bytes.Buffer

	status := Run([]string{
		"--non-interactive",
		"--output", outputPath,
		"--issuer", "https://issuer.example.com/",
		"--audience", "api, web",
		"--jwks-file", "./jwks.json",
		"--algorithms", "RS256,ES256",
		"--clock-skew-seconds", "45",
	}, bytes.NewBufferString(""), &stdout, &stderr)

	if status != exitcode.Success {
		t.Fatalf("Run() status = %d, stderr = %q", status, stderr.String())
	}

	got, err := config.Load(outputPath)
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	if got.Issuer != "https://issuer.example.com/" {
		t.Fatalf("issuer = %q", got.Issuer)
	}
	if got.Schema != config.SchemaURL {
		t.Fatalf("schema = %q, want %q", got.Schema, config.SchemaURL)
	}
	if len(got.Audiences) != 2 || got.Audiences[0] != "api" || got.Audiences[1] != "web" {
		t.Fatalf("audiences = %#v", got.Audiences)
	}
	if got.JWKSFile != "./jwks.json" || got.JWKSURL != "" {
		t.Fatalf("JWKS source = file %q, URL %q", got.JWKSFile, got.JWKSURL)
	}
	if len(got.AllowedAlgs) != 2 || got.AllowedAlgs[0] != "RS256" || got.AllowedAlgs[1] != "ES256" {
		t.Fatalf("allowed algorithms = %#v", got.AllowedAlgs)
	}
	if got.ClockSkewSec != 45 || !got.Required.Expiration || !got.Required.Issuer || !got.Required.Audience {
		t.Fatalf("generated policy defaults = %#v", got)
	}
}

func TestRunRefusesToOverwriteWithoutForce(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	args := []string{
		"--non-interactive",
		"--output", outputPath,
		"--issuer", "https://issuer.example.com/",
		"--audience", "api",
		"--jwks-file", "./jwks.json",
	}

	if status := Run(args, bytes.NewBufferString(""), &bytes.Buffer{}, &bytes.Buffer{}); status != exitcode.Success {
		t.Fatalf("initial Run() status = %d", status)
	}

	var stderr bytes.Buffer
	status := Run(args, bytes.NewBufferString(""), &bytes.Buffer{}, &stderr)
	if status != exitcode.ConfigurationError {
		t.Fatalf("overwrite Run() status = %d, want %d", status, exitcode.ConfigurationError)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("use --force to overwrite it")) {
		t.Fatalf("overwrite error = %q", stderr.String())
	}
}

func TestRunInteractiveUsesPromptedValuesAndDefaults(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "authlint.json")
	input := bytes.NewBufferString("https://issuer.example.com/\napi\n./jwks.json\n\n\n")
	var stdout, stderr bytes.Buffer

	status := Run([]string{"--output", outputPath}, input, &stdout, &stderr)
	if status != exitcode.Success {
		t.Fatalf("Run() status = %d, stderr = %q", status, stderr.String())
	}

	got, err := config.Load(outputPath)
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	if got.Issuer != "https://issuer.example.com/" || len(got.Audiences) != 1 || got.Audiences[0] != "api" {
		t.Fatalf("prompted values = %#v", got)
	}
	if got.JWKSFile != "./jwks.json" || got.ClockSkewSec != 30 || len(got.AllowedAlgs) != 1 || got.AllowedAlgs[0] != "RS256" {
		t.Fatalf("default values = %#v", got)
	}
}
