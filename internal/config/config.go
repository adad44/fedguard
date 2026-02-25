package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fedguard/internal/report"
	"gopkg.in/yaml.v3"
)

const DefaultConfigPath = ".fedguard.yaml"

// Config controls scanner behavior while keeping deterministic defaults.
type Config struct {
	IgnoredDirs       []string         `yaml:"ignored_dirs"`
	MaxFileSizeBytes  int64            `yaml:"max_file_size_bytes"`
	DisabledRuleIDs   []string         `yaml:"disabled_rule_ids"`
	StatusWeights     StatusWeights    `yaml:"status_weights"`
	StatusBands       report.ScoreBands `yaml:"status_bands"`
	CriticalOverride  bool             `yaml:"critical_override"`
	OllamaHost        string           `yaml:"ollama_host"`
	OllamaModel       string           `yaml:"ollama_model"`
	AITimeoutSeconds  int              `yaml:"ai_timeout_seconds"`
}

// StatusWeights stores YAML-facing integer values.
type StatusWeights struct {
	Critical int `yaml:"critical"`
	High     int `yaml:"high"`
	Medium   int `yaml:"medium"`
	Low      int `yaml:"low"`
}

// Defaults returns opinionated defaults aligned with the project requirements.
func Defaults() Config {
	return Config{
		IgnoredDirs:      []string{".git", "node_modules", "vendor", "build", "dist", "bin", "out"},
		MaxFileSizeBytes: 1 << 20,
		StatusWeights: StatusWeights{
			Critical: 40,
			High:     15,
			Medium:   5,
			Low:      1,
		},
		StatusBands: report.ScoreBands{
			LowMax:      9,
			ModerateMax: 24,
		},
		CriticalOverride: true,
		OllamaHost:       "http://127.0.0.1:11434",
		OllamaModel:      "llama3.1",
		AITimeoutSeconds: 20,
	}
}

// Load resolves config from explicit path or default repo path.
func Load(explicitPath string) (Config, string, error) {
	cfg := Defaults()

	var cfgPath string
	if strings.TrimSpace(explicitPath) != "" {
		cfgPath = explicitPath
	} else {
		cfgPath = DefaultConfigPath
	}

	info, err := os.Stat(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, "", nil
		}
		return Config{}, "", fmt.Errorf("read config stat: %w", err)
	}
	if info.IsDir() {
		return Config{}, "", fmt.Errorf("config path %q is a directory", cfgPath)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return Config{}, "", fmt.Errorf("read config file: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, "", fmt.Errorf("parse config yaml: %w", err)
	}

	cfg.IgnoredDirs = normalizeDirs(cfg.IgnoredDirs)
	if cfg.MaxFileSizeBytes <= 0 {
		cfg.MaxFileSizeBytes = Defaults().MaxFileSizeBytes
	}
	if cfg.AITimeoutSeconds <= 0 {
		cfg.AITimeoutSeconds = Defaults().AITimeoutSeconds
	}
	if strings.TrimSpace(cfg.OllamaHost) == "" {
		cfg.OllamaHost = Defaults().OllamaHost
	}
	if strings.TrimSpace(cfg.OllamaModel) == "" {
		cfg.OllamaModel = Defaults().OllamaModel
	}
	applyWeightDefaults(&cfg)
	applyBandDefaults(&cfg)

	abs, _ := filepath.Abs(cfgPath)
	return cfg, abs, nil
}

// StatusConfig converts YAML config into reporting calculation config.
func (c Config) StatusConfig() report.StatusConfig {
	return report.StatusConfig{
		Weights: map[report.Severity]int{
			report.SeverityCritical: c.StatusWeights.Critical,
			report.SeverityHigh:     c.StatusWeights.High,
			report.SeverityMedium:   c.StatusWeights.Medium,
			report.SeverityLow:      c.StatusWeights.Low,
		},
		Bands:            c.StatusBands,
		CriticalOverride: c.CriticalOverride,
	}
}

func normalizeDirs(dirs []string) []string {
	if len(dirs) == 0 {
		return Defaults().IgnoredDirs
	}
	out := make([]string, 0, len(dirs))
	seen := map[string]struct{}{}
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	if len(out) == 0 {
		return Defaults().IgnoredDirs
	}
	return out
}

func applyWeightDefaults(cfg *Config) {
	d := Defaults().StatusWeights
	if cfg.StatusWeights.Critical <= 0 {
		cfg.StatusWeights.Critical = d.Critical
	}
	if cfg.StatusWeights.High <= 0 {
		cfg.StatusWeights.High = d.High
	}
	if cfg.StatusWeights.Medium <= 0 {
		cfg.StatusWeights.Medium = d.Medium
	}
	if cfg.StatusWeights.Low <= 0 {
		cfg.StatusWeights.Low = d.Low
	}
}

func applyBandDefaults(cfg *Config) {
	d := Defaults().StatusBands
	if cfg.StatusBands.LowMax <= 0 {
		cfg.StatusBands.LowMax = d.LowMax
	}
	if cfg.StatusBands.ModerateMax <= 0 {
		cfg.StatusBands.ModerateMax = d.ModerateMax
	}
	if cfg.StatusBands.ModerateMax < cfg.StatusBands.LowMax {
		cfg.StatusBands.ModerateMax = d.ModerateMax
	}
}
