package rules

import (
	"regexp"

	"fedguard/internal/report"
)

var (
	loggingDisabledRe = regexp.MustCompile(`(?i)\b(logging|audit|log)\b\s*[:=]\s*(false|0|off|disabled|none)\b`)
	goSilentErrRe     = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{\s*\}`)
	jsSilentCatchRe   = regexp.MustCompile(`(?i)catch\s*\([^)]*\)\s*\{\s*\}`)
	pySilentExceptRe  = regexp.MustCompile(`(?i)except\s+[^:]+:\s*pass`)
	assignErrNoUseRe  = regexp.MustCompile(`(?i)\b_\s*=\s*err\b`)
)

// LoggingRule detects audit/logging coverage gaps.
type LoggingRule struct{}

func (r LoggingRule) ID() string { return "FG-LOG-001" }

func (r LoggingRule) Evaluate(ctx FileContext) []report.Finding {
	findings := make([]report.Finding, 0, 3)

	if line := findLineForMatch(ctx.Lines, loggingDisabledRe); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-LOG-001",
			Title:       "Logging or auditing appears disabled",
			Description: "Configuration suggests logging/audit controls are disabled.",
			Line:        line,
			Severity:    report.SeverityHigh,
			Remediation: "Enable logging and auditing flags, and route logs to retained storage with access controls.",
		})
	}

	if line := detectSilentErrorPattern(ctx); line > 0 {
		findings = append(findings, report.Finding{
			RuleID:      "FG-LOG-002",
			Title:       "Silent error handling pattern detected",
			Description: "Error handling appears to suppress failures without logging/auditing context.",
			Line:        line,
			Severity:    report.SeverityMedium,
			Remediation: "Log caught/returned errors with context and preserve auditability of failures.",
		})
	}

	if appearsBackendService(ctx) && mentionsErrorWithoutLogging(ctx.Content) {
		findings = append(findings, report.Finding{
			RuleID:      "FG-LOG-003",
			Title:       "Backend service heuristic missing logging references",
			Description: "Service-like file references errors but no logging/audit keywords were detected.",
			Line:        0,
			Severity:    report.SeverityMedium,
			Remediation: "Add structured error/audit logging in service handlers and critical execution paths.",
		})
	}

	return findings
}

func detectSilentErrorPattern(ctx FileContext) int {
	patterns := []*regexp.Regexp{goSilentErrRe, jsSilentCatchRe, pySilentExceptRe, assignErrNoUseRe}
	for _, p := range patterns {
		if line := findLineForMatch(ctx.Lines, p); line > 0 {
			return line
		}
	}
	return 0
}

func appearsBackendService(ctx FileContext) bool {
	if !isCodeExt(ctx.Ext, ctx.Name) {
		return false
	}
	return containsAnyFold(ctx.FilePath, "service", "server", "api", "handler", "controller")
}

func mentionsErrorWithoutLogging(content string) bool {
	mentionsError := containsAnyFold(content, "err", "error", "exception")
	mentionsLog := containsAnyFold(content, "log.", "logger", "zap.", "slog.", "console.error", "printStackTrace", "audit")
	return mentionsError && !mentionsLog
}

func isCodeExt(ext, name string) bool {
	if name == "Dockerfile" {
		return true
	}
	switch ext {
	case ".go", ".py", ".js", ".ts", ".java", ".cs", ".sh":
		return true
	default:
		return false
	}
}
