package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/exitcode"
	"github.com/golang-jwt/jwt/v5"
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

func TestRunRootHelpListsCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != exitcode.Success {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	for _, command := range []string{"authlint init", "authlint oidc inspect", "authlint oauth check", "authlint authz check", "authlint session check", "authlint bundle check"} {
		if !strings.Contains(stderr.String(), command) {
			t.Fatalf("help output missing %q: %s", command, stderr.String())
		}
	}
	for _, link := range []string{"https://authlint.dev/docs", "https://authlint.dev/rules"} {
		if !strings.Contains(stderr.String(), link) {
			t.Fatalf("help output missing documentation link %q: %s", link, stderr.String())
		}
	}
}

func TestRunBundleCheckAnnotatesJSONFindings(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "session.json")
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(policyPath, []byte(`{"cookie":{"secure":false},"session":{},"csrf":{"required":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, []byte(`{"checks":[{"type":"session","config":"session.json"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"bundle", "check", "--config", bundlePath, "--json"}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"source": "session.json"`) || !strings.Contains(stdout.String(), `"rule_id": "SESSION001"`) {
		t.Fatalf("unexpected bundle findings: %s", stdout.String())
	}
}

func TestRunOIDCHelpSucceeds(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"oidc", "check", "--help"}, &stdout, &stderr); code != exitcode.Success {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Usage of authlint oidc check") {
		t.Fatalf("unexpected help output: %q", stderr.String())
	}
}

func TestRunOAuthCheckRendersFindings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "oauth.json")
	if err := os.WriteFile(configPath, []byte(`{"authorization_endpoint":"http://idp.example/authorize","response_types":["token"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"oauth", "check", "--config", configPath, "--json"}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "OAUTH002"`) || !strings.Contains(stdout.String(), `"rule_id": "OAUTH005"`) {
		t.Fatalf("unexpected findings: %s", stdout.String())
	}
}

func TestRunAuthzCheckRendersFindings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "authz.json")
	if err := os.WriteFile(configPath, []byte(`{"default_role":"missing","roles":[{"name":"admin","permissions":["*"]}],"assignments":[{"subject":"svc","roles":["missing"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz", "check", "--config", configPath, "--json"}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "AUTHZ007"`) || !strings.Contains(stdout.String(), `"rule_id": "AUTHZ010"`) {
		t.Fatalf("unexpected findings: %s", stdout.String())
	}
}

func TestRunSessionCheckRendersFindings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(configPath, []byte(`{"cookie":{"secure":false},"session":{},"csrf":{"required":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"session", "check", "--config", configPath, "--json"}, &stdout, &stderr)
	if code != exitcode.Failures {
		t.Fatalf("got exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "SESSION001"`) || !strings.Contains(stdout.String(), `"rule_id": "SESSION012"`) {
		t.Fatalf("unexpected findings: %s", stdout.String())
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

func TestRunOIDCRequiresSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"oidc"}, &stdout, &stderr); code != exitcode.ConfigurationError {
		t.Fatalf("got exit code %d", code)
	}
	if !strings.Contains(stderr.String(), "oidc check") || !strings.Contains(stderr.String(), "oidc inspect") {
		t.Fatalf("unexpected error: %q", stderr.String())
	}
}

func TestRunOIDCInspectRequiresIssuer(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"oidc", "inspect"}, &stdout, &stderr); code != exitcode.ConfigurationError {
		t.Fatalf("got exit code %d", code)
	}
	if !strings.Contains(stderr.String(), "--issuer is required") {
		t.Fatalf("unexpected error: %q", stderr.String())
	}
}

func TestRunOIDCInspectRendersMetadata(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			t.Fatalf("unexpected discovery path: %s", r.URL.Path)
		}
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, server.URL, server.URL+"/keys")
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"oidc", "inspect", "--issuer", server.URL, "--json"}, &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("got exit code %d, stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"issuer": "`+server.URL+`"`) || !strings.Contains(stdout.String(), `"jwks_uri": "`+server.URL+`/keys"`) {
		t.Fatalf("unexpected metadata: %s", stdout.String())
	}
}

func TestRunOIDCCheckDiscoversJWKSAndValidatesToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = w.Write([]byte(`{"issuer":"` + server.URL + `","jwks_uri":"` + server.URL + `/keys"}`))
		case "/keys":
			n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "", "alg": "RS256", "use": "sig", "n": n, "e": e}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": server.URL,
		"aud": "authlint-api",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"oidc", "check", "--issuer", server.URL, "--audience", "authlint-api", "--token", token, "--json"}, &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("got exit code %d, stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "[]") {
		t.Fatalf("unexpected findings: %s", stdout.String())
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
