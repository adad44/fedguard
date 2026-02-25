package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fedguard/internal/report"
)

// Options controls local Ollama explanation behavior.
type Options struct {
	Host      string
	Model     string
	Timeout   time.Duration
	NoNetwork bool
}

// GenerateExplanations generates AI text for deterministic findings only.
func GenerateExplanations(ctx context.Context, scan report.ScanReport, opts Options) (map[string]report.Explanation, error) {
	baseURL, err := validateHost(opts.Host, opts.NoNetwork)
	if err != nil {
		return nil, err
	}
	if len(scan.Findings) == 0 {
		return map[string]report.Explanation{}, nil
	}

	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if strings.TrimSpace(opts.Model) == "" {
		opts.Model = "llama3.1"
	}

	client := &http.Client{Timeout: opts.Timeout}
	explanations := make(map[string]report.Explanation, len(scan.Findings))

	for _, finding := range scan.Findings {
		text, err := explainFinding(ctx, client, baseURL, opts.Model, finding)
		if err != nil {
			return nil, err
		}
		key := report.FindingKey(finding)
		explanations[key] = report.Explanation{
			FindingKey: key,
			RuleID:     finding.RuleID,
			FilePath:   finding.FilePath,
			Line:       finding.Line,
			Model:      opts.Model,
			Generated:  "AI-generated",
			Text:       strings.TrimSpace(text),
		}
	}

	return explanations, nil
}

func explainFinding(ctx context.Context, client *http.Client, baseURL, model string, finding report.Finding) (string, error) {
	target := strings.TrimRight(baseURL, "/") + "/api/generate"
	prompt := buildFindingPrompt(finding)

	payload := map[string]any{
		"model":  model,
		"prompt": prompt,
		"stream": false,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ollama request failed (is Ollama running at %s?): %w", baseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("ollama returned status %d", resp.StatusCode)
	}

	var out struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode ollama response: %w", err)
	}
	if strings.TrimSpace(out.Response) == "" {
		return "No explanation returned by model.", nil
	}
	return out.Response, nil
}

func buildFindingPrompt(f report.Finding) string {
	line := "n/a"
	if f.Line > 0 {
		line = fmt.Sprintf("%d", f.Line)
	}
	return fmt.Sprintf(`You are assisting with remediation for a deterministic compliance finding.
Do not change the finding. Explain risk and list practical remediation steps.

Rule: %s
Title: %s
Description: %s
File: %s
Line: %s
Severity: %s

Output format:
1) Plain-English risk explanation (2-3 sentences)
2) Remediation checklist (3-6 bullets)
3) Verification steps (2-4 bullets)
`, f.RuleID, f.Title, f.Description, f.FilePath, line, strings.ToUpper(string(f.Severity)))
}

func validateHost(host string, noNetwork bool) (string, error) {
	if strings.TrimSpace(host) == "" {
		host = "http://127.0.0.1:11434"
	}
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	u, err := url.Parse(host)
	if err != nil {
		return "", fmt.Errorf("invalid ollama host: %w", err)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("invalid ollama host %q", host)
	}
	if !isLoopbackHost(u.Hostname()) {
		if noNetwork {
			return "", fmt.Errorf("--no-network requires localhost/loopback ollama host, got %q", host)
		}
		return "", fmt.Errorf("ollama host must be localhost/loopback only; external hosts are not allowed")
	}

	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "11434")
	}
	return u.String(), nil
}

func isLoopbackHost(hostname string) bool {
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	ip := net.ParseIP(hostname)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}
