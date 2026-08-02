// Package exitcode defines AuthLint's process exit-code contract.
package exitcode

const (
	Success            = 0
	Warnings           = 1
	Failures           = 2
	ConfigurationError = 3
)
