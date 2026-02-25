package rules

import (
	"regexp"

	"fedguard/internal/report"
)

var (
	httpURLRe                = regexp.MustCompile(`(?i)\bhttp://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+`)
	plaintextCredentialKVRe  = regexp.MustCompile(`(?i)\b(password|passwd|credential|api[_-]?key|secret)\b\s*[:=]\s*[^\s#]{3,}`)
)

// EncryptionRule detects transport/storage encryption anti-patterns.
type EncryptionRule struct{}

func (r EncryptionRule) ID() string { return "FG-ENC-001" }

func (r EncryptionRule) Evaluate(ctx FileContext) []report.Finding {
	findings := make([]report.Finding, 0, 3)

	if line := findLineForMatch(ctx.Lines, httpURLRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ENC-001",
			Title:       "Insecure HTTP URL detected",
			Description: "HTTP endpoint reference found where encrypted HTTPS transport is expected.",
			Line:        line,
			Severity:    report.SeverityMedium,
			Remediation: "Replace HTTP endpoints with HTTPS and enforce TLS in service/client configuration.",
		})
	}

	if line := findLineForMatch(ctx.Lines, plaintextCredentialKVRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ENC-002",
			Title:       "Plaintext credential storage pattern detected",
			Description: "Credential-like value appears to be stored unencrypted. Secret content is redacted.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Store credentials in encrypted secret management systems and reference them at runtime.",
		})
	}

	if isConfigLike(ctx.Ext, ctx.Name) && containsCredentialContext(ctx.Content) && !containsEncryptionIndicator(ctx.Content) {
		findings = append(findings, report.Finding{
			RuleID:      "FG-ENC-003",
			Title:       "Missing encryption indicator in credentialed config",
			Description: "Config contains credential-related keys without TLS/encryption indicators.",
			Line:        0,
			Severity:    report.SeverityMedium,
			Remediation: "Add explicit encryption controls (TLS/SSL/encrypt/KMS) in configuration and documentation.",
		})
	}

	return findings
}

func isConfigLike(ext, name string) bool {
	switch ext {
	case ".yaml", ".yml", ".json", ".env", ".ini", ".conf", ".tf":
		return true
	default:
		return name == "Dockerfile"
	}
}

func containsCredentialContext(content string) bool {
	return containsAnyFold(content, "password", "credential", "secret", "token", "api_key", "apikey")
}

func containsEncryptionIndicator(content string) bool {
	return containsAnyFold(content, "https", "tls", "ssl", "encrypt", "encrypted", "kms", "vault")
}
