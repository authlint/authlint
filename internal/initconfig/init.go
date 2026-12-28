// Package initconfig implements the AuthLint policy-generation command.
package initconfig

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/authlint/authlint/internal/config"
	"github.com/authlint/authlint/internal/exitcode"
)

// Run generates a policy from flags or interactive prompts.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("authlint init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	outputPath := flags.String("output", "authlint.json", "path for the generated JSON policy")
	issuer := flags.String("issuer", "", "trusted JWT issuer")
	audience := flags.String("audience", "", "allowed audience or comma-separated audiences")
	jwksURL := flags.String("jwks-url", "", "JWKS URL")
	jwksFile := flags.String("jwks-file", "", "local JWKS file")
	algorithms := flags.String("algorithms", "RS256", "allowed algorithm or comma-separated algorithms")
	clockSkew := flags.Int64("clock-skew-seconds", 30, "allowed clock skew in seconds")
	force := flags.Bool("force", false, "overwrite an existing output file")
	nonInteractive := flags.Bool("non-interactive", false, "fail instead of prompting for missing values")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitcode.Success
		}
		return exitcode.ConfigurationError
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(stderr, "error: unexpected arguments:", strings.Join(flags.Args(), " "))
		return exitcode.ConfigurationError
	}

	values := initValues{
		issuer:       strings.TrimSpace(*issuer),
		audiences:    splitCSV(*audience),
		jwksURL:      strings.TrimSpace(*jwksURL),
		jwksFile:     strings.TrimSpace(*jwksFile),
		algorithms:   splitCSV(*algorithms),
		clockSkewSec: *clockSkew,
	}
	if *nonInteractive {
		if err := values.validate(); err != nil {
			return configurationError(stderr, err)
		}
	} else {
		var err error
		values, err = promptValues(stdin, stdout, values)
		if err != nil {
			return configurationError(stderr, err)
		}
	}
	if err := values.validate(); err != nil {
		return configurationError(stderr, err)
	}
	if _, err := os.Stat(*outputPath); err == nil && !*force {
		return configurationError(stderr, fmt.Errorf("%s already exists; use --force to overwrite it", *outputPath))
	} else if err != nil && !os.IsNotExist(err) {
		return configurationError(stderr, fmt.Errorf("inspect output file: %w", err))
	}

	policy := config.Config{
		Schema:       config.SchemaURL,
		Issuer:       values.issuer,
		Audiences:    values.audiences,
		JWKSFile:     values.jwksFile,
		JWKSURL:      values.jwksURL,
		AllowedAlgs:  values.algorithms,
		Required:     config.RequiredClaims{Expiration: true, Issuer: true, Audience: true},
		ClockSkewSec: values.clockSkewSec,
	}
	if err := config.Save(*outputPath, policy); err != nil {
		return configurationError(stderr, err)
	}
	fmt.Fprintln(stdout, "Created", *outputPath)
	return exitcode.Success
}

func configurationError(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return exitcode.ConfigurationError
}

type initValues struct {
	issuer       string
	audiences    []string
	jwksURL      string
	jwksFile     string
	algorithms   []string
	clockSkewSec int64
}

func (v initValues) validate() error {
	if v.issuer == "" {
		return fmt.Errorf("--issuer is required")
	}
	if len(v.audiences) == 0 {
		return fmt.Errorf("--audience is required")
	}
	if (v.jwksURL == "") == (v.jwksFile == "") {
		return fmt.Errorf("provide exactly one of --jwks-url or --jwks-file")
	}
	if len(v.algorithms) == 0 {
		return fmt.Errorf("--algorithms must not be empty")
	}
	if v.clockSkewSec < 0 {
		return fmt.Errorf("--clock-skew-seconds must not be negative")
	}
	return nil
}

func promptValues(stdin io.Reader, stdout io.Writer, values initValues) (initValues, error) {
	reader := bufio.NewReader(stdin)
	var err error
	values.issuer, err = promptRequired(reader, stdout, "Issuer", values.issuer)
	if err != nil {
		return values, err
	}
	audience, err := promptRequired(reader, stdout, "Audience (comma-separated)", strings.Join(values.audiences, ","))
	if err != nil {
		return values, err
	}
	values.audiences = splitCSV(audience)
	if values.jwksURL == "" && values.jwksFile == "" {
		jwks, err := promptRequired(reader, stdout, "JWKS URL or local file", "")
		if err != nil {
			return values, err
		}
		if strings.HasPrefix(jwks, "http://") || strings.HasPrefix(jwks, "https://") {
			values.jwksURL = jwks
		} else {
			values.jwksFile = jwks
		}
	}
	algorithms, err := promptWithDefault(reader, stdout, "Allowed algorithms (comma-separated)", strings.Join(values.algorithms, ","), "RS256")
	if err != nil {
		return values, err
	}
	values.algorithms = splitCSV(algorithms)
	clockSkew, err := promptWithDefault(reader, stdout, "Clock skew seconds", fmt.Sprintf("%d", values.clockSkewSec), "30")
	if err != nil {
		return values, err
	}
	if _, err := fmt.Sscan(clockSkew, &values.clockSkewSec); err != nil {
		return values, fmt.Errorf("clock skew seconds must be an integer")
	}
	return values, nil
}

func promptRequired(reader *bufio.Reader, stdout io.Writer, label, value string) (string, error) {
	value, err := promptWithDefault(reader, stdout, label, value, "")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	return strings.TrimSpace(value), nil
}

func promptWithDefault(reader *bufio.Reader, stdout io.Writer, label, value, fallback string) (string, error) {
	display := value
	if display == "" {
		display = fallback
	}
	if display != "" {
		fmt.Fprintf(stdout, "%s [%s]: ", label, display)
	} else {
		fmt.Fprintf(stdout, "%s: ", label)
	}
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", fmt.Errorf("interactive input ended")
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return display, nil
	}
	return line, nil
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
