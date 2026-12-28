package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/authlint/authlint/internal/authzcheck"
	"github.com/authlint/authlint/internal/bundle"
	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/exitcode"
	"github.com/authlint/authlint/internal/finding"
	"github.com/authlint/authlint/internal/initconfig"
	"github.com/authlint/authlint/internal/input"
	"github.com/authlint/authlint/internal/jwtcheck"
	"github.com/authlint/authlint/internal/oauthcheck"
	"github.com/authlint/authlint/internal/oidcdiscovery"
	"github.com/authlint/authlint/internal/output"
	"github.com/authlint/authlint/internal/sessioncheck"
)

var version = "dev"

func main() {
	os.Exit(runWithInput(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithInput(args, strings.NewReader(""), stdout, stderr)
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "init" {
		return initconfig.Run(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "oidc" {
		return runOIDC(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "oauth" {
		return runOAuth(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "authz" {
		return runAuthz(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "session" {
		return runSession(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "bundle" {
		return runBundle(args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("authlint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage:")
		fmt.Fprintln(flags.Output(), "  authlint [flags]                         Validate a JWT")
		fmt.Fprintln(flags.Output(), "  authlint init                            Generate a JWT policy")
		fmt.Fprintln(flags.Output(), "  authlint oidc check                      Discover OIDC metadata and validate a JWT")
		fmt.Fprintln(flags.Output(), "  authlint oidc inspect                    Inspect OIDC metadata without a JWT")
		fmt.Fprintln(flags.Output(), "  authlint oauth check --config FILE      Lint an OAuth client policy")
		fmt.Fprintln(flags.Output(), "  authlint authz check --config FILE      Lint an authorization policy")
		fmt.Fprintln(flags.Output(), "  authlint session check --config FILE    Lint a session security policy")
		fmt.Fprintln(flags.Output(), "  authlint bundle check --config FILE     Run multiple explicit policy checks")
		fmt.Fprintln(flags.Output(), "")
		fmt.Fprintln(flags.Output(), "Examples:")
		fmt.Fprintln(flags.Output(), "  authlint init")
		fmt.Fprintln(flags.Output(), "  authlint --token-file token.jwt --config authlint.json")
		fmt.Fprintln(flags.Output(), "")
		fmt.Fprintln(flags.Output(), "Documentation:")
		fmt.Fprintln(flags.Output(), "  https://authlint.dev/docs")
		fmt.Fprintln(flags.Output(), "  https://authlint.dev/rules")
		fmt.Fprintln(flags.Output(), "")
		fmt.Fprintln(flags.Output(), "Flags:")
		flags.PrintDefaults()
	}
	token := flags.String("token", "", "JWT string to validate")
	tokenFile := flags.String("token-file", "", "file containing a JWT to validate")
	configFile := flags.String("config", "", "JSON validation configuration")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	showVersion := flags.Bool("version", false, "print the AuthLint version")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return exitcode.Success
	}
	if (*token == "" && *tokenFile == "") || (*token != "" && *tokenFile != "") {
		fmt.Fprintln(stderr, "error: provide exactly one of --token or --token-file")
		return exitcode.ConfigurationError
	}
	if *configFile == "" {
		fmt.Fprintln(stderr, "error: --config is required")
		return exitcode.ConfigurationError
	}

	cfg, err := config.Load(*configFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	var tokenString string
	if *token != "" {
		tokenString, err = input.FromString(*token)
	} else {
		tokenString, err = input.FromFile(*tokenFile)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}

	findings, err := jwtcheck.Validate(tokenString, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		output.Terminal(stdout, findings)
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func runOIDC(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "check" && args[0] != "inspect") {
		fmt.Fprintln(stderr, "error: use `authlint oidc check` or `authlint oidc inspect`")
		return exitcode.ConfigurationError
	}
	if args[0] == "inspect" {
		return runOIDCInspect(args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("authlint oidc check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	issuer := flags.String("issuer", "", "trusted OpenID issuer")
	audience := flags.String("audience", "", "allowed audience or comma-separated audiences")
	token := flags.String("token", "", "JWT string to validate")
	tokenFile := flags.String("token-file", "", "file containing a JWT to validate")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	clockSkew := flags.Int64("clock-skew-seconds", 30, "allowed clock skew in seconds")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *issuer == "" || *audience == "" {
		fmt.Fprintln(stderr, "error: --issuer and --audience are required")
		return exitcode.ConfigurationError
	}
	if (*token == "" && *tokenFile == "") || (*token != "" && *tokenFile != "") {
		fmt.Fprintln(stderr, "error: provide exactly one of --token or --token-file")
		return exitcode.ConfigurationError
	}
	jwksURL, err := oidcdiscovery.Discover(*issuer)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	cfg := config.Config{
		Issuer:       *issuer,
		Audiences:    splitCSV(*audience),
		JWKSURL:      jwksURL,
		ClockSkewSec: *clockSkew,
	}
	var tokenString string
	if *token != "" {
		tokenString, err = input.FromString(*token)
	} else {
		tokenString, err = input.FromFile(*tokenFile)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	findings, err := jwtcheck.Validate(tokenString, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		output.Terminal(stdout, findings)
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func runOIDCInspect(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("authlint oidc inspect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	issuer := flags.String("issuer", "", "trusted OpenID issuer")
	jsonOutput := flags.Bool("json", false, "emit discovered metadata as JSON")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *issuer == "" {
		fmt.Fprintln(stderr, "error: --issuer is required")
		return exitcode.ConfigurationError
	}
	document, err := oidcdiscovery.Inspect(*issuer)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	if *jsonOutput {
		if err := output.JSONValue(stdout, document); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
		return exitcode.Success
	}
	fmt.Fprintf(stdout, "✓ OIDC provider passed AuthLint inspection\n  Issuer: %s\n  JWKS:   %s\n", document.Issuer, document.JWKSURI)
	return exitcode.Success
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func runOAuth(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "error: use `authlint oauth check`")
		return exitcode.ConfigurationError
	}
	flags := flag.NewFlagSet("authlint oauth check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "", "JSON OAuth configuration")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *configFile == "" {
		fmt.Fprintln(stderr, "error: --config is required")
		return exitcode.ConfigurationError
	}
	cfg, err := oauthcheck.Load(*configFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	findings := oauthcheck.Check(cfg)
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		output.TerminalWithSuccess(stdout, findings, "OAuth policy passed AuthLint validation")
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func runAuthz(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "error: use `authlint authz check`")
		return exitcode.ConfigurationError
	}
	flags := flag.NewFlagSet("authlint authz check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "", "JSON authorization policy")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *configFile == "" {
		fmt.Fprintln(stderr, "error: --config is required")
		return exitcode.ConfigurationError
	}
	cfg, err := authzcheck.Load(*configFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	findings := authzcheck.Check(cfg)
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		output.TerminalWithSuccess(stdout, findings, "Authorization policy passed AuthLint validation")
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func runSession(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "error: use `authlint session check`")
		return exitcode.ConfigurationError
	}
	flags := flag.NewFlagSet("authlint session check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "", "JSON session security policy")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *configFile == "" {
		fmt.Fprintln(stderr, "error: --config is required")
		return exitcode.ConfigurationError
	}
	cfg, err := sessioncheck.Load(*configFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	findings := sessioncheck.Check(cfg)
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		output.TerminalWithSuccess(stdout, findings, "Session policy passed AuthLint validation")
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func runBundle(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "error: use `authlint bundle check`")
		return exitcode.ConfigurationError
	}
	flags := flag.NewFlagSet("authlint bundle check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "", "JSON policy bundle manifest")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	sarifOutput := flags.String("sarif", "", "write SARIF findings to this file")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if *configFile == "" {
		fmt.Fprintln(stderr, "error: --config is required")
		return exitcode.ConfigurationError
	}
	manifest, err := bundle.Load(*configFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	results, err := bundle.Run(manifest)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitcode.ConfigurationError
	}
	findings := flattenBundleResults(results)
	if *jsonOutput {
		if err := output.JSON(stdout, findings); err != nil {
			fmt.Fprintln(stderr, "error: write JSON output:", err)
			return exitcode.ConfigurationError
		}
	} else {
		for _, result := range results {
			message := fmt.Sprintf("%s policy passed AuthLint validation", result.Check.Type)
			output.TerminalWithSuccess(stdout, result.Findings, message)
		}
	}
	if *sarifOutput != "" {
		if err := output.SARIFFile(*sarifOutput, findings); err != nil {
			fmt.Fprintln(stderr, "error: write SARIF output:", err)
			return exitcode.ConfigurationError
		}
	}
	return resultCode(findings)
}

func flattenBundleResults(results []bundle.Result) []finding.Finding {
	findings := make([]finding.Finding, 0)
	for _, result := range results {
		findings = append(findings, result.Findings...)
	}
	return findings
}

func resultCode(findings []finding.Finding) int {
	for _, item := range findings {
		if item.Severity == finding.SeverityFailure {
			return exitcode.Failures
		}
	}
	if len(findings) > 0 {
		return exitcode.Warnings
	}
	return exitcode.Success
}
