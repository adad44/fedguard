package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ToJSON returns pretty JSON output.
func ToJSON(r ScanReport) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderTerminal renders report in a deterministic, human-readable format.
func RenderTerminal(r ScanReport, quiet bool) string {
	if quiet {
		return fmt.Sprintf("STATUS: %s", r.Status)
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("STATUS: %s\n\n", r.Status))

	writeSeveritySection(&b, "CRITICAL", SeverityCritical, r.Findings)
	writeSeveritySection(&b, "HIGH", SeverityHigh, r.Findings)
	writeSeveritySection(&b, "MEDIUM", SeverityMedium, r.Findings)
	writeSeveritySection(&b, "LOW", SeverityLow, r.Findings)
	writePassSection(&b, r)

	if len(r.Explanations) > 0 {
		b.WriteString("\nAI EXPLANATIONS (AI-generated; findings unchanged)\n")
		keys := make([]string, 0, len(r.Explanations))
		for k := range r.Explanations {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ex := r.Explanations[k]
			b.WriteString(fmt.Sprintf("- %s:%d [%s] %s\n", ex.FilePath, ex.Line, ex.RuleID, ex.Text))
		}
	}

	return strings.TrimSpace(b.String())
}

func writeSeveritySection(b *strings.Builder, header string, sev Severity, findings []Finding) {
	b.WriteString(header + "\n")
	count := 0
	for _, f := range findings {
		if f.Severity != sev {
			continue
		}
		count++
		lineText := "n/a"
		if f.Line > 0 {
			lineText = fmt.Sprintf("%d", f.Line)
		}
		b.WriteString(fmt.Sprintf("- [%s] %s\n", f.RuleID, f.Title))
		b.WriteString(fmt.Sprintf("  Description: %s\n", f.Description))
		b.WriteString(fmt.Sprintf("  File: %s\n", f.FilePath))
		b.WriteString(fmt.Sprintf("  Line: %s\n", lineText))
		b.WriteString(fmt.Sprintf("  Severity: %s\n", strings.ToUpper(string(f.Severity))))
		b.WriteString(fmt.Sprintf("  Remediation: %s\n", f.Remediation))
	}
	if count == 0 {
		b.WriteString("- None\n")
	}
	b.WriteString("\n")
}

func writePassSection(b *strings.Builder, r ScanReport) {
	b.WriteString("PASS\n")
	if len(r.Findings) == 0 {
		b.WriteString("- No deterministic findings detected.\n")
	} else {
		b.WriteString("- Not achieved (findings present).\n")
	}
	b.WriteString("\n")
}
