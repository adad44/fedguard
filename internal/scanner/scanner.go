package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"fedguard/internal/report"
	"fedguard/internal/rules"
)

// Options configures deterministic scanning behavior.
type Options struct {
	RootPath         string
	IgnoredDirs      []string
	MaxFileSizeBytes int64
	DisabledRuleIDs  map[string]struct{}
}

// Result is the full deterministic scanner output before report shaping.
type Result struct {
	Findings     []report.Finding
	SkippedFiles []report.SkippedFile
	ScannedFiles int
}

// Engine runs deterministic rules over candidate files.
type Engine struct {
	rules []rules.Rule
}

// NewEngine creates a scan engine with a fixed rule set.
func NewEngine(ruleSet []rules.Rule) *Engine {
	copyRules := make([]rules.Rule, len(ruleSet))
	copy(copyRules, ruleSet)
	return &Engine{rules: copyRules}
}

// Scan recursively scans files under options.RootPath.
func (e *Engine) Scan(options Options) (Result, error) {
	rootAbs, err := filepath.Abs(options.RootPath)
	if err != nil {
		return Result{}, fmt.Errorf("resolve scan root: %w", err)
	}

	candidates, err := collectCandidates(rootAbs, options.IgnoredDirs)
	if err != nil {
		return Result{}, err
	}

	if len(candidates) == 0 {
		return Result{}, nil
	}

	workerCount := runtime.NumCPU()
	if workerCount < 2 {
		workerCount = 2
	}
	if workerCount > 8 {
		workerCount = 8
	}

	type fileResult struct {
		findings []report.Finding
		skipped  *report.SkippedFile
		err      error
	}

	jobs := make(chan string)
	results := make(chan fileResult, len(candidates))

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for file := range jobs {
				findings, skipped, err := scanFile(rootAbs, file, options.MaxFileSizeBytes, e.rules, options.DisabledRuleIDs)
				results <- fileResult{findings: findings, skipped: skipped, err: err}
			}
		}()
	}

	go func() {
		for _, file := range candidates {
			jobs <- file
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	allFindings := make([]report.Finding, 0)
	skipped := make([]report.SkippedFile, 0)
	for r := range results {
		if r.err != nil {
			return Result{}, r.err
		}
		if r.skipped != nil {
			skipped = append(skipped, *r.skipped)
		}
		allFindings = append(allFindings, r.findings...)
	}

	allFindings = dedupeFindings(allFindings)
	report.SortFindings(allFindings)
	report.SortSkippedFiles(skipped)

	return Result{
		Findings:     allFindings,
		SkippedFiles: skipped,
		ScannedFiles: len(candidates) - len(skipped),
	}, nil
}

func collectCandidates(root string, ignoredDirs []string) ([]string, error) {
	ignoreSet := make(map[string]struct{}, len(ignoredDirs))
	for _, d := range ignoredDirs {
		ignoreSet[d] = struct{}{}
	}

	candidates := make([]string, 0, 256)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root {
				if _, ok := ignoreSet[d.Name()]; ok {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if isSupportedFile(d.Name()) {
			candidates = append(candidates, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk target path: %w", err)
	}
	sort.Strings(candidates)
	return candidates, nil
}

func isSupportedFile(name string) bool {
	if strings.HasPrefix(name, "Dockerfile") {
		return true
	}
	if strings.HasPrefix(strings.ToLower(name), ".env") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".yaml", ".yml", ".json", ".env", ".ini", ".conf", ".tf", ".py", ".go", ".js", ".ts", ".java", ".cs", ".sh":
		return true
	default:
		return false
	}
}

func scanFile(rootAbs, filePath string, maxBytes int64, ruleSet []rules.Rule, disabled map[string]struct{}) ([]report.Finding, *report.SkippedFile, error) {
	rel, err := filepath.Rel(rootAbs, filePath)
	if err != nil {
		rel = filePath
	}
	rel = filepath.ToSlash(rel)

	st, err := os.Stat(filePath)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		return nil, &report.SkippedFile{FilePath: rel, Reason: fmt.Sprintf("file exceeds max size (%d bytes)", maxBytes)}, nil
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", rel, err)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, &report.SkippedFile{FilePath: rel, Reason: fmt.Sprintf("file exceeds max size (%d bytes)", maxBytes)}, nil
	}
	if isLikelyBinary(data) {
		return nil, &report.SkippedFile{FilePath: rel, Reason: "binary-like file"}, nil
	}

	content := string(data)
	ext := strings.ToLower(filepath.Ext(filePath))
	name := filepath.Base(filePath)
	if strings.HasPrefix(strings.ToLower(name), ".env") {
		ext = ".env"
	}
	ctx := rules.FileContext{
		RootPath: rootAbs,
		FilePath: rel,
		Ext:      ext,
		Name:     name,
		Content:  content,
		Lines:    strings.Split(content, "\n"),
	}

	findings := make([]report.Finding, 0)
	for _, r := range ruleSet {
		if _, off := disabled[r.ID()]; off {
			continue
		}
		ruleFindings := r.Evaluate(ctx)
		for i := range ruleFindings {
			ruleFindings[i].FilePath = rel
			if ruleFindings[i].Line < 0 {
				ruleFindings[i].Line = 0
			}
		}
		findings = append(findings, ruleFindings...)
	}

	return findings, nil, nil
}

func isLikelyBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	limit := len(data)
	if limit > 8000 {
		limit = 8000
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func dedupeFindings(findings []report.Finding) []report.Finding {
	if len(findings) == 0 {
		return findings
	}
	seen := make(map[string]struct{}, len(findings))
	out := findings[:0]
	for _, f := range findings {
		key := fmt.Sprintf("%s|%s|%d|%s|%s", f.RuleID, f.FilePath, f.Line, f.Severity, f.Title)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, f)
	}
	return out
}
