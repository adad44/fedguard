package main

import (
	"testing"

	"fedguard/internal/compliance"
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

func TestApplyComplianceMappings(t *testing.T) {
	catalog, err := compliance.LoadDefaultCatalog()
	if err != nil {
		t.Fatalf("load compliance catalog: %v", err)
	}

	mapped := applyComplianceMappings([]report.Finding{{RuleID: "FG-SEC-004"}}, catalog)
	if len(mapped) != 1 || mapped[0].Compliance == nil {
		t.Fatalf("expected compliance mapping for known rule")
	}
	if len(mapped[0].Compliance.NIST80053) == 0 {
		t.Fatalf("expected NIST controls for mapped rule")
	}
}
