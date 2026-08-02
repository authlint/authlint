package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/exitcode"
	"github.com/authlint/authlint/internal/finding"
	"github.com/authlint/authlint/internal/input"
	"github.com/authlint/authlint/internal/jwtcheck"
	"github.com/authlint/authlint/internal/output"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("authlint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	token := flags.String("token", "", "JWT string to validate")
	tokenFile := flags.String("token-file", "", "file containing a JWT to validate")
	configFile := flags.String("config", "", "JSON validation configuration")
	jsonOutput := flags.Bool("json", false, "emit JSON findings")
	showVersion := flags.Bool("version", false, "print the AuthLint version")
	if err := flags.Parse(args); err != nil {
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
	return resultCode(findings)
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
