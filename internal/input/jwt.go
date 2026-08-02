// Package input loads JWT text from supported CLI inputs.
package input

import (
	"fmt"
	"os"
	"strings"
)

func FromString(token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("JWT input is empty")
	}
	return token, nil
}

func FromFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read JWT file: %w", err)
	}
	return FromString(string(data))
}
