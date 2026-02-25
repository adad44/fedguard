package report

import "testing"

func TestParseSeverity(t *testing.T) {
	sev, err := ParseSeverity("HIGH")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sev != SeverityHigh {
		t.Fatalf("expected high, got %q", sev)
	}

	if _, err := ParseSeverity("bad"); err == nil {
		t.Fatalf("expected error for invalid severity")
	}
}

func TestComputeScoreStatus(t *testing.T) {
	cfg := StatusConfig{
		Weights: map[Severity]int{
			SeverityCritical: 40,
			SeverityHigh:     15,
			SeverityMedium:   5,
			SeverityLow:      1,
		},
		Bands:            ScoreBands{LowMax: 9, ModerateMax: 24},
		CriticalOverride: true,
	}

	score, status := ComputeScoreStatus(nil, cfg)
	if score != 0 || status != "PASS" {
		t.Fatalf("expected PASS/0, got %s/%d", status, score)
	}

	findings := []Finding{{Severity: SeverityMedium}, {Severity: SeverityLow}}
	score, status = ComputeScoreStatus(findings, cfg)
	if score != 6 || status != "LOW" {
		t.Fatalf("expected LOW/6, got %s/%d", status, score)
	}

	findings = []Finding{{Severity: SeverityHigh}, {Severity: SeverityMedium}}
	score, status = ComputeScoreStatus(findings, cfg)
	if score != 20 || status != "MODERATE" {
		t.Fatalf("expected MODERATE/20, got %s/%d", status, score)
	}

	findings = []Finding{{Severity: SeverityCritical}}
	score, status = ComputeScoreStatus(findings, cfg)
	if score != 40 || status != "NOT READY" {
		t.Fatalf("expected NOT READY/40, got %s/%d", status, score)
	}
}
