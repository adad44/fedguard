package rules

import (
	"regexp"

	"fedguard/internal/report"
)

var (
	defaultCredsRe        = regexp.MustCompile(`(?i)\b(admin|root|test|guest)\b\s*[:=/]\s*\b(admin|root|password|123456|guest|changeme)\b`)
	anonymousEnabledRe    = regexp.MustCompile(`(?i)\b(anonymous|allow_anonymous|anonymous_access)\b\s*[:=]\s*(true|1|yes|on|enabled)\b`)
	weakLengthRe          = regexp.MustCompile(`(?i)\b(min_password_length|minlength|password_length)\b\s*[:=]\s*([0-7])\b`)
	complexityDisabledRe  = regexp.MustCompile(`(?i)\b(require_special|require_number|password_complexity|complexity|require_uppercase)\b\s*[:=]\s*(false|0|off|disabled)\b`)
)

// AccessControlRule checks for deterministic access-control weaknesses.
type AccessControlRule struct{}

func (r AccessControlRule) ID() string { return "FG-ACC-001" }

func (r AccessControlRule) Evaluate(ctx FileContext) []report.Finding {
	findings := make([]report.Finding, 0, 4)

	if line := findLineForMatch(ctx.Lines, defaultCredsRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ACC-001",
			Title:       "Default credential pattern detected",
			Description: "Common default credential combination appears in source/config.",
			Line:        line,
			Severity:    report.SeverityCritical,
			Remediation: "Replace defaults with unique credentials and enforce secret rotation for all affected accounts.",
		})
	}

	if line := findLineForMatch(ctx.Lines, anonymousEnabledRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ACC-002",
			Title:       "Anonymous access appears enabled",
			Description: "Configuration indicates anonymous access may be enabled.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Disable anonymous access and require authenticated identity for all protected operations.",
		})
	}

	if line := findLineForMatch(ctx.Lines, weakLengthRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ACC-003",
			Title:       "Weak password minimum length policy",
			Description: "Password policy indicates a minimum length below recommended thresholds.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Set minimum password length to at least 12 and pair with complexity and lockout controls.",
		})
	}

	if line := findLineForMatch(ctx.Lines, complexityDisabledRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ACC-004",
			Title:       "Password complexity requirement appears disabled",
			Description: "Policy hints indicate password complexity checks are disabled.",
			Line:        line,
			Severity:    report.SeverityMedium,
			Remediation: "Enable password complexity and enforce additional authentication factors for privileged access.",
		})
	}

	if appearsAuthSurface(ctx) && !containsAnyFold(ctx.Content, "mfa", "2fa", "totp", "otp", "authenticator") {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ACC-005",
			Title:       "Authentication surface lacks MFA references (heuristic)",
			Description: "Auth/login-related content detected without MFA-related indicators.",
			Line:        0,
			Severity:    report.SeverityMedium,
			Remediation: "Document and implement MFA for user and privileged authentication flows.",
		})
	}

	return findings
}

func appearsAuthSurface(ctx FileContext) bool {
	return containsAnyFold(ctx.FilePath, "auth", "login", "identity", "user") || containsAnyFold(ctx.Content, "authentication", "login", "password", "identity provider")
}
