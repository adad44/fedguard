package report

import (
	"fmt"
	"sort"
	"strings"
)

// Severity is the normalized impact classification for a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

var severityRank = map[Severity]int{
	SeverityCritical: 4,
	SeverityHigh:     3,
	SeverityMedium:   2,
	SeverityLow:      1,
}

// ParseSeverity parses user input into a normalized Severity.
func ParseSeverity(value string) (Severity, error) {
	s := Severity(strings.ToLower(strings.TrimSpace(value)))
	if _, ok := severityRank[s]; !ok {
		return "", fmt.Errorf("invalid severity %q (expected: critical|high|medium|low)", value)
	}
	return s, nil
}

// Rank returns severity ordering for sort/comparison.
func (s Severity) Rank() int {
	return severityRank[s]
}

// Finding is a deterministic scanner result.
type Finding struct {
	RuleID      string                `json:"rule_id"`
	Title       string                `json:"title"`
	Description string                `json:"description"`
	FilePath    string                `json:"file_path"`
	Line        int                   `json:"line"`
	Severity    Severity              `json:"severity"`
	Remediation string                `json:"remediation"`
	Compliance  *ComplianceReferences `json:"compliance,omitempty"`
}

// ComplianceReferences links a finding to external control frameworks.
type ComplianceReferences struct {
	NIST80053       []string `json:"nist_800_53,omitempty"`
	CMMC20          []string `json:"cmmc_2_0,omitempty"`
	FedRAMPFamilies []string `json:"fedramp_families,omitempty"`
	Confidence      string   `json:"confidence,omitempty"`
}

// Summary groups finding counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Pass     int `json:"pass"`
	Total    int `json:"total"`
}

// SkippedFile captures files intentionally skipped for safety/performance.
type SkippedFile struct {
	FilePath string `json:"file_path"`
	Reason   string `json:"reason"`
}

// Explanation is AI-generated context attached to a deterministic finding.
type Explanation struct {
	FindingKey string `json:"finding_key"`
	RuleID     string `json:"rule_id"`
	FilePath   string `json:"file_path"`
	Line       int    `json:"line"`
	Model      string `json:"model"`
	Generated  string `json:"generated"`
	Text       string `json:"text"`
}

// ScanReport is the canonical output schema.
type ScanReport struct {
	SchemaVersion string                 `json:"schema_version"`
	GeneratedAt   string                 `json:"generated_at"`
	TargetPath    string                 `json:"target_path"`
	Status        string                 `json:"status"`
	Score         int                    `json:"score"`
	Summary       Summary                `json:"summary"`
	Findings      []Finding              `json:"findings"`
	SkippedFiles  []SkippedFile          `json:"skipped_files,omitempty"`
	Explanations  map[string]Explanation `json:"explanations,omitempty"`
	Metadata      map[string]string      `json:"metadata,omitempty"`
}

// ScoreBands controls status labels derived from weighted score.
type ScoreBands struct {
	LowMax      int `yaml:"low_max"`
	ModerateMax int `yaml:"moderate_max"`
}

// StatusConfig drives deterministic status generation.
type StatusConfig struct {
	Weights          map[Severity]int
	Bands            ScoreBands
	CriticalOverride bool
}

func (cfg StatusConfig) weightFor(sev Severity) int {
	if cfg.Weights == nil {
		return 0
	}
	return cfg.Weights[sev]
}

// ComputeScoreStatus computes weighted score and status label from all findings.
func ComputeScoreStatus(findings []Finding, cfg StatusConfig) (score int, status string) {
	hasCritical := false
	for _, f := range findings {
		score += cfg.weightFor(f.Severity)
		if f.Severity == SeverityCritical {
			hasCritical = true
		}
	}

	if len(findings) == 0 {
		return 0, "PASS"
	}
	if cfg.CriticalOverride && hasCritical {
		return score, "NOT READY"
	}
	if score == 0 {
		return score, "PASS"
	}
	if score <= cfg.Bands.LowMax {
		return score, "LOW"
	}
	if score <= cfg.Bands.ModerateMax {
		return score, "MODERATE"
	}
	return score, "NOT READY"
}

// BuildSummary builds severity totals for output.
func BuildSummary(findings []Finding) Summary {
	s := Summary{}
	for _, f := range findings {
		s.Total++
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	if s.Total == 0 {
		s.Pass = 1
	}
	return s
}

// SortFindings ensures deterministic ordering independent of scan parallelism.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		fi := findings[i]
		fj := findings[j]
		if fi.Severity.Rank() != fj.Severity.Rank() {
			return fi.Severity.Rank() > fj.Severity.Rank()
		}
		if fi.FilePath != fj.FilePath {
			return fi.FilePath < fj.FilePath
		}
		if fi.Line != fj.Line {
			return fi.Line < fj.Line
		}
		if fi.RuleID != fj.RuleID {
			return fi.RuleID < fj.RuleID
		}
		return fi.Title < fj.Title
	})
}

// SortSkippedFiles ensures deterministic skipped-file ordering.
func SortSkippedFiles(skipped []SkippedFile) {
	sort.Slice(skipped, func(i, j int) bool {
		if skipped[i].FilePath != skipped[j].FilePath {
			return skipped[i].FilePath < skipped[j].FilePath
		}
		return skipped[i].Reason < skipped[j].Reason
	})
}

// FilterAtOrAbove filters findings at/above threshold.
func FilterAtOrAbove(findings []Finding, threshold Severity) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.Severity.Rank() >= threshold.Rank() {
			out = append(out, f)
		}
	}
	return out
}

// HasAtOrAbove reports whether any finding meets threshold.
func HasAtOrAbove(findings []Finding, threshold Severity) bool {
	for _, f := range findings {
		if f.Severity.Rank() >= threshold.Rank() {
			return true
		}
	}
	return false
}

// FindingKey returns deterministic key for AI explanations map.
func FindingKey(f Finding) string {
	return fmt.Sprintf("%s|%s|%d", f.RuleID, f.FilePath, f.Line)
}
