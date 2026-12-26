// Package sessioncheck validates framework-agnostic browser session policy.
package sessioncheck

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/authlint/authlint/internal/finding"
)

type Config struct {
	Cookie  Cookie  `json:"cookie"`
	Session Session `json:"session"`
	CSRF    CSRF    `json:"csrf"`
}

type Cookie struct {
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site"`
	Domain   string `json:"domain"`
}

type Session struct {
	IdleTimeoutSeconds      int64 `json:"idle_timeout_seconds"`
	AbsoluteTimeoutSeconds  int64 `json:"absolute_timeout_seconds"`
	RotateOnLogin           bool  `json:"rotate_on_login"`
	RotateOnPrivilegeChange bool  `json:"rotate_on_privilege_change"`
	InvalidateOnLogout      bool  `json:"invalidate_on_logout"`
}

type CSRF struct {
	Required bool `json:"required"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read session config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse session config: %w", err)
	}
	return cfg, nil
}

func Check(cfg Config) []finding.Finding {
	findings := make([]finding.Finding, 0)
	if !cfg.Cookie.Secure {
		findings = append(findings, failure("SESSION001", "Session cookie is not Secure", "The session cookie does not require HTTPS.", "Browsers can disclose a session identifier over an unencrypted connection.", "Set cookie.secure to true and serve authenticated traffic over HTTPS."))
	}
	if !cfg.Cookie.HTTPOnly {
		findings = append(findings, failure("SESSION002", "Session cookie is not HttpOnly", "Client-side scripts can read the session cookie.", "XSS or injected script can steal a readable session identifier.", "Set cookie.http_only to true."))
	}
	sameSite := strings.ToLower(strings.TrimSpace(cfg.Cookie.SameSite))
	if sameSite == "" {
		findings = append(findings, warning("SESSION003", "SameSite is not configured", "The session cookie has no explicit SameSite policy.", "Explicit cookie scope reduces cross-site request exposure and makes policy review predictable.", "Set cookie.same_site to Lax or Strict unless a documented cross-site flow requires None."))
	}
	if sameSite == "none" && !cfg.Cookie.Secure {
		findings = append(findings, failure("SESSION004", "SameSite=None cookie is not Secure", "SameSite=None is configured without Secure.", "Cross-site cookies without HTTPS protection can expose session identifiers.", "Set cookie.secure to true or avoid SameSite=None."))
	}
	if strings.HasPrefix(cfg.Cookie.Domain, ".") || strings.Count(cfg.Cookie.Domain, ".") < 1 && cfg.Cookie.Domain != "" {
		findings = append(findings, warning("SESSION005", "Session cookie domain is broad", fmt.Sprintf("The cookie domain is %q.", cfg.Cookie.Domain), "A broadly scoped cookie is sent to more hosts and increases the impact of a compromised sibling host.", "Scope the cookie to the smallest trusted host or domain."))
	}
	if cfg.Session.IdleTimeoutSeconds <= 0 {
		findings = append(findings, failure("SESSION006", "Idle timeout is not configured", "The session has no positive idle timeout.", "Sessions without inactivity expiration remain usable after a user stops using them.", "Set a positive idle_timeout_seconds appropriate for the risk of the application."))
	} else if cfg.Session.IdleTimeoutSeconds > 3600 {
		findings = append(findings, warning("SESSION006", "Idle timeout is long", fmt.Sprintf("The idle timeout is %d seconds.", cfg.Session.IdleTimeoutSeconds), "Long inactivity windows extend the time available for a stolen session to be replayed.", "Prefer an idle timeout of 3600 seconds or less unless the risk is documented."))
	}
	if cfg.Session.AbsoluteTimeoutSeconds <= 0 {
		findings = append(findings, failure("SESSION007", "Absolute timeout is not configured", "The session has no positive absolute timeout.", "An idle timeout alone can keep an active stolen session alive indefinitely.", "Set a positive absolute_timeout_seconds."))
	} else if cfg.Session.AbsoluteTimeoutSeconds > 86400 {
		findings = append(findings, warning("SESSION007", "Absolute timeout is long", fmt.Sprintf("The absolute timeout is %d seconds.", cfg.Session.AbsoluteTimeoutSeconds), "Long-lived sessions increase the impact window of credential theft.", "Prefer an absolute timeout of 86400 seconds or less unless the risk is documented."))
	}
	if cfg.Session.IdleTimeoutSeconds > 0 && cfg.Session.AbsoluteTimeoutSeconds > 0 && cfg.Session.AbsoluteTimeoutSeconds < cfg.Session.IdleTimeoutSeconds {
		findings = append(findings, failure("SESSION008", "Absolute timeout is shorter than idle timeout", "The absolute timeout cannot outlast the idle timeout.", "Contradictory timeout policy is difficult to reason about and may produce unexpected session termination.", "Set absolute_timeout_seconds greater than or equal to idle_timeout_seconds."))
	}
	if !cfg.Session.RotateOnLogin {
		findings = append(findings, failure("SESSION009", "Session ID is not rotated on login", "The policy does not rotate the session identifier after authentication.", "Reusing a pre-authentication identifier permits session fixation.", "Rotate the session ID after every successful login or re-authentication."))
	}
	if !cfg.Session.RotateOnPrivilegeChange {
		findings = append(findings, warning("SESSION010", "Session ID is not rotated on privilege change", "The policy does not rotate the session identifier after a privilege change.", "A stable identifier across privilege changes increases the impact of fixation and confused-deputy bugs.", "Rotate the session ID when the user's privilege level changes."))
	}
	if !cfg.Session.InvalidateOnLogout {
		findings = append(findings, failure("SESSION011", "Logout does not invalidate the session", "The policy does not invalidate the server-side session on logout.", "A logged-out session identifier may remain replayable.", "Invalidate the session server-side on logout and reject it thereafter."))
	}
	if !cfg.CSRF.Required {
		findings = append(findings, failure("SESSION012", "CSRF protection is not required", "The policy does not require CSRF protection for cookie-authenticated requests.", "Browsers attach cookies automatically, allowing another site to forge authenticated requests.", "Require a CSRF defense for state-changing cookie-authenticated requests."))
	}
	return findings
}

func failure(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityFailure, Title: title, Message: message, Why: why, Remediation: remediation}
}

func warning(id, title, message, why, remediation string) finding.Finding {
	return finding.Finding{RuleID: id, Severity: finding.SeverityWarning, Title: title, Message: message, Why: why, Remediation: remediation}
}
