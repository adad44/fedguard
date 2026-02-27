package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fedguard/internal/ai"
	"fedguard/internal/compliance"
	"fedguard/internal/config"
	"fedguard/internal/report"
	"fedguard/internal/rules"
	"fedguard/internal/scanner"
)

func main() {
	exit := run(os.Args[1:])
	os.Exit(exit)
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 1
	}

	switch args[0] {
	case "scan":
		code, err := runScan(args[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return code
	case "explain":
		code, err := runExplain(args[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return code
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		printUsage(os.Stderr)
		return 1
	}
}

func runScan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	jsonOut := fs.Bool("json", false, "Output machine-readable JSON report")
	quiet := fs.Bool("quiet", false, "Minimal terminal output")
	severityFilter := fs.String("severity", "", "Filter findings by severity (at-or-above): critical|high|medium|low")
	failOn := fs.String("fail-on", "", "Exit with code 2 if finding at/above severity exists")
	cfgPath := fs.String("config", "", "Path to config file")
	noNetwork := fs.Bool("no-network", false, "Disallow non-localhost AI hosts and keep execution offline-safe")
	explain := fs.Bool("explain", false, "Generate AI explanations for deterministic findings")
	complianceMap := fs.Bool("compliance-map", false, "Attach NIST/CMMC/FedRAMP control references to findings in JSON output")
	ollamaHost := fs.String("ollama-host", "", "Local Ollama host (default from config or http://127.0.0.1:11434)")
	ollamaModel := fs.String("ollama-model", "", "Ollama model name (default from config or llama3.1)")
	aiTimeout := fs.Duration("ai-timeout", 0, "AI timeout (e.g. 20s)")

	if err := fs.Parse(args); err != nil {
		return 1, err
	}

	paths := fs.Args()
	if len(paths) != 1 {
		return 1, errors.New("scan requires exactly one <path> argument")
	}
	root := paths[0]

	cfg, cfgUsedPath, err := config.Load(*cfgPath)
	if err != nil {
		return 1, err
	}

	disabled := make(map[string]struct{}, len(cfg.DisabledRuleIDs))
	for _, id := range cfg.DisabledRuleIDs {
		disabled[id] = struct{}{}
	}

	engine := scanner.NewEngine(rules.DefaultRules())
	result, err := engine.Scan(scanner.Options{
		RootPath:         root,
		IgnoredDirs:      cfg.IgnoredDirs,
		MaxFileSizeBytes: cfg.MaxFileSizeBytes,
		DisabledRuleIDs:  disabled,
	})
	if err != nil {
		return 1, err
	}

	allFindings := result.Findings
	score, status := report.ComputeScoreStatus(allFindings, cfg.StatusConfig())

	displayFindings := allFindings
	if strings.TrimSpace(*severityFilter) != "" {
		sev, err := report.ParseSeverity(*severityFilter)
		if err != nil {
			return 1, err
		}
		displayFindings = report.FilterAtOrAbove(displayFindings, sev)
	}

	if *complianceMap {
		catalog, err := compliance.LoadDefaultCatalog()
		if err != nil {
			return 1, err
		}
		displayFindings = applyComplianceMappings(displayFindings, catalog)
	}

	targetAbs, _ := filepath.Abs(root)
	scanReport := report.ScanReport{
		SchemaVersion: "1.0",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		TargetPath:    filepath.ToSlash(targetAbs),
		Status:        status,
		Score:         score,
		Summary:       report.BuildSummary(displayFindings),
		Findings:      displayFindings,
		SkippedFiles:  result.SkippedFiles,
		Metadata: map[string]string{
			"engine":             "fedguard",
			"deterministic":      "true",
			"scanned_file_count": fmt.Sprintf("%d", result.ScannedFiles),
			"all_findings_count": fmt.Sprintf("%d", len(allFindings)),
		},
	}
	if cfgUsedPath != "" {
		scanReport.Metadata["config_path"] = filepath.ToSlash(cfgUsedPath)
	}
	if strings.TrimSpace(*severityFilter) != "" {
		scanReport.Metadata["severity_filter"] = strings.ToLower(strings.TrimSpace(*severityFilter))
	}
	if *complianceMap {
		scanReport.Metadata["compliance_map"] = "enabled"
	}

	if *explain {
		host := firstNonEmpty(*ollamaHost, cfg.OllamaHost)
		model := firstNonEmpty(*ollamaModel, cfg.OllamaModel)
		timeout := *aiTimeout
		if timeout <= 0 {
			timeout = time.Duration(cfg.AITimeoutSeconds) * time.Second
		}

		explained, err := ai.GenerateExplanations(context.Background(), scanReport, ai.Options{
			Host:      host,
			Model:     model,
			Timeout:   timeout,
			NoNetwork: *noNetwork,
		})
		if err != nil {
			return 1, err
		}
		scanReport.Explanations = explained
	}

	if *jsonOut {
		blob, err := report.ToJSON(scanReport)
		if err != nil {
			return 1, err
		}
		fmt.Println(string(blob))
	} else {
		fmt.Println(report.RenderTerminal(scanReport, *quiet))
	}

	return computeExitCode(allFindings, *failOn)
}

func runExplain(args []string) (int, error) {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", true, "Output JSON with AI explanations")
	quiet := fs.Bool("quiet", false, "Minimal terminal output")
	noNetwork := fs.Bool("no-network", false, "Disallow non-localhost AI hosts")
	ollamaHost := fs.String("ollama-host", "http://127.0.0.1:11434", "Local Ollama host")
	ollamaModel := fs.String("ollama-model", "llama3.1", "Ollama model")
	aiTimeout := fs.Duration("ai-timeout", 20*time.Second, "AI timeout (e.g. 20s)")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}

	rest := fs.Args()
	if len(rest) != 1 {
		return 1, errors.New("explain requires exactly one <report.json> argument")
	}

	data, err := os.ReadFile(rest[0])
	if err != nil {
		return 1, fmt.Errorf("read report file: %w", err)
	}
	var scanReport report.ScanReport
	if err := json.Unmarshal(data, &scanReport); err != nil {
		return 1, fmt.Errorf("parse report json: %w", err)
	}

	explanations, err := ai.GenerateExplanations(context.Background(), scanReport, ai.Options{
		Host:      *ollamaHost,
		Model:     *ollamaModel,
		Timeout:   *aiTimeout,
		NoNetwork: *noNetwork,
	})
	if err != nil {
		return 1, err
	}
	scanReport.Explanations = explanations

	if *jsonOut {
		blob, err := report.ToJSON(scanReport)
		if err != nil {
			return 1, err
		}
		fmt.Println(string(blob))
	} else {
		fmt.Println(report.RenderTerminal(scanReport, *quiet))
	}

	return 0, nil
}

func computeExitCode(findings []report.Finding, failOnRaw string) (int, error) {
	if strings.TrimSpace(failOnRaw) == "" {
		if len(findings) > 0 {
			return 1, nil
		}
		return 0, nil
	}

	threshold, err := report.ParseSeverity(failOnRaw)
	if err != nil {
		return 1, err
	}

	if report.HasAtOrAbove(findings, threshold) {
		return 2, nil
	}
	if len(findings) > 0 {
		return 1, nil
	}
	return 0, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func applyComplianceMappings(findings []report.Finding, catalog compliance.Catalog) []report.Finding {
	mapped := make([]report.Finding, 0, len(findings))
	for _, f := range findings {
		f2 := f
		if ref, ok := catalog.Rules[f.RuleID]; ok {
			f2.Compliance = &report.ComplianceReferences{
				NIST80053:       append([]string(nil), ref.NIST80053...),
				CMMC20:          append([]string(nil), ref.CMMC20...),
				FedRAMPFamilies: append([]string(nil), ref.FedRAMPFamilies...),
				Confidence:      ref.Confidence,
			}
		}
		mapped = append(mapped, f2)
	}
	return mapped
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `fedguard - deterministic gov compliance scanner

Usage:
  fedguard scan <path> [flags]
  fedguard explain <report.json> [flags]

Scan flags:
  --json
  --quiet
  --severity <critical|high|medium|low>
  --fail-on <critical|high|medium|low>
  --config <file>
  --no-network
  --explain
  --compliance-map
  --ollama-host <url>
  --ollama-model <model>
  --ai-timeout <duration>

Explain flags:
  --json
  --quiet
  --no-network
  --ollama-host <url>
  --ollama-model <model>
  --ai-timeout <duration>
`)
}
