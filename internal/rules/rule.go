package rules

import "fedguard/internal/report"

// FileContext is immutable input for deterministic rule evaluation.
type FileContext struct {
	RootPath string
	FilePath string // repo-relative, slash normalized
	Ext      string
	Name     string
	Content  string
	Lines    []string
}

// Rule is the extension point for deterministic finding generators.
type Rule interface {
	ID() string
	Evaluate(ctx FileContext) []report.Finding
}
