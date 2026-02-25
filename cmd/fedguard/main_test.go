package main

import (
	"testing"

	"fedguard/internal/report"
)

func TestComputeExitCode(t *testing.T) {
	findings := []report.Finding{{Severity: report.SeverityMedium}}

	code, err := computeExitCode(nil, "")
	if err != nil || code != 0 {
		t.Fatalf("expected 0,nil got %d,%v", code, err)
	}

	code, err = computeExitCode(findings, "")
	if err != nil || code != 1 {
		t.Fatalf("expected 1,nil got %d,%v", code, err)
	}

	code, err = computeExitCode(findings, "high")
	if err != nil || code != 1 {
		t.Fatalf("expected 1,nil got %d,%v", code, err)
	}

	findings = append(findings, report.Finding{Severity: report.SeverityCritical})
	code, err = computeExitCode(findings, "high")
	if err != nil || code != 2 {
		t.Fatalf("expected 2,nil got %d,%v", code, err)
	}
}
