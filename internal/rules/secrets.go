package rules

import (
	"regexp"
	"strings"

	"fedguard/internal/report"
)

var (
	passwordAssignmentRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd)\s*[:=]\s*[^\s#]{3,}`)
	apiTokenAssignmentRe = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token)\b\s*[:=]\s*[^\s#]{8,}`)
	bearerTokenRe        = regexp.MustCompile(`(?i)authorization\s*[:=]\s*bearer\s+[a-z0-9\-._~+/]+=*`)
	privateKeyBlockRe    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	highEntropyTokenRe   = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{32,}\b`)
)

type SecretPatternRule struct{}

func (r SecretPatternRule) ID() string { return "FG-SEC-001" }

func (r SecretPatternRule) Evaluate(ctx FileContext) []report.Finding {
	findings := make([]report.Finding, 0, 4)

	if line := findLineForMatch(ctx.Lines, passwordAssignmentRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-SEC-001",
			Title:       "Credential-like assignment detected",
			Description: "Potential plaintext password assignment detected. Secret values are redacted.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Move credentials to a secure secret store or environment-injected runtime secret; avoid committed plaintext values.",
		})
	}

	if line := findLineForMatch(ctx.Lines, apiTokenAssignmentRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-SEC-002",
			Title:       "API key/token-like assignment detected",
			Description: "Potential API key or token assignment detected. Secret values are redacted.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Use short-lived credentials from a secret manager and avoid storing static tokens in repository files.",
		})
	}

	if line := findLineForMatch(ctx.Lines, bearerTokenRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-SEC-003",
			Title:       "Bearer token exposure pattern detected",
			Description: "Authorization Bearer token pattern detected. Token content is redacted.",
			Line:        line,
			Severity:    report.SeverityCritical,
			Remediation: "Revoke and rotate exposed tokens immediately, then replace with runtime token injection.",
		})
	}

	if line := findLineForMatch(ctx.Lines, privateKeyBlockRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-SEC-004",
			Title:       "Private key block detected",
			Description: "Private key material pattern found in source-controlled content.",
			Line:        line,
			Severity:    report.SeverityCritical,
			Remediation: "Remove private key material from repository, rotate keys, and load keys from secure runtime secret storage.",
		})
	}

	if line := detectHighEntropyLine(ctx.Lines); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-SEC-005",
			Title:       "High-entropy token candidate detected",
			Description: "A long high-entropy string may represent a secret. Value is redacted.",
			Line:        line,
			Severity:    report.SeverityMedium,
			Remediation: "Review this value; if secret, rotate and externalize to secure secret storage.",
		})
	}

	return findings
}

func detectHighEntropyLine(lines []string) int {
	for i, line := range lines {
		candidates := highEntropyTokenRe.FindAllString(line, -1)
		for _, candidate := range candidates {
			if strings.Contains(candidate, "${") {
				continue
			}
			if shannonEntropy(candidate) >= 4.0 {
				return i + 1
			}
		}
	}
	return 0
}
