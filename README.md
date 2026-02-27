# FEDGUARD

`fedguard` is a deterministic, offline-capable government-style compliance scanner CLI written in Go.

## Guarantees
- Deterministic findings and severity
- No telemetry
- No external APIs
- Offline-safe scanning
- Local AI (Ollama) optional and **explanations-only**

## Commands

### Scan
```bash
fedguard scan <path>
```

Required/primary flags:
- `--json`
- `--quiet`
- `--severity <critical|high|medium|low>` (at-or-above filter)
- `--fail-on <critical|high|medium|low>`
- `--config <path>`
- `--no-network`
- `--compliance-map` (attach NIST/CMMC/FedRAMP references to findings in JSON)

Phase 2 flags:
- `--explain`
- `--ollama-host` (default `http://127.0.0.1:11434`)
- `--ollama-model` (default `llama3.1`)
- `--ai-timeout` (duration, e.g. `20s`)

Examples:
```bash
fedguard scan .
fedguard scan . --severity high --fail-on high --json
fedguard scan . --json --compliance-map
fedguard scan . --json --explain --ollama-model llama3.1
```

### Explain Existing Report
```bash
fedguard explain report.json
```

Example:
```bash
fedguard explain report.json --ollama-host http://127.0.0.1:11434 --ollama-model llama3.1
```

## Exit Codes
- `0` no findings
- `1` findings present, but none at/above `--fail-on` (or any findings when `--fail-on` is unset)
- `2` at least one finding at/above `--fail-on`

## Deterministic Rule Coverage (MVP)
- Secrets detection
- Encryption issues
- Logging/auditing gaps
- Access control weaknesses

## Supported Files
- `.yaml .yml .json .env .ini .conf .tf`
- `.py .go .js .ts .java .cs .sh Dockerfile`

Ignored directories by default:
- `.git`, `node_modules`, `vendor`, `build`, `dist`, `bin`, `out`

## Build

### Prerequisites
- Go 1.22+

### Local build (static binary)
```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o bin/fedguard ./cmd/fedguard
```

### Cross-platform builds
```bash
# Linux
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -buildid=" -o bin/fedguard-linux-amd64 ./cmd/fedguard

# macOS
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w -buildid=" -o bin/fedguard-darwin-arm64 ./cmd/fedguard

# Windows
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -buildid=" -o bin/fedguard-windows-amd64.exe ./cmd/fedguard
```

## Config
By default, `fedguard` looks for `.fedguard.yaml` in the working directory.

Example config:
```yaml
ignored_dirs:
  - .git
  - node_modules
  - vendor
  - build
  - dist
  - bin
  - out

max_file_size_bytes: 1048576

disabled_rule_ids: []

status_weights:
  critical: 40
  high: 15
  medium: 5
  low: 1

status_bands:
  low_max: 9
  moderate_max: 24

critical_override: true

ollama_host: http://127.0.0.1:11434
ollama_model: llama3.1
ai_timeout_seconds: 20
```

## AI Safety Model
- AI is **off by default**.
- AI never creates/removes findings.
- AI never changes severity.
- AI never changes compliance status.
- AI output is isolated in `explanations` as `AI-generated` content.
- Ollama host must be loopback/localhost only.

## Architecture
```text
/cmd/fedguard
/internal/scanner
/internal/rules
/internal/report
/internal/config
/internal/ai
/internal/compliance
```

Rule engine is modular via `rules.Rule` interface and `rules.DefaultRules()` registry.

## Compliance Mapping

FedGuard can enrich JSON findings with framework references (NIST 800-53, CMMC 2.0, FedRAMP families) using:

```bash
fedguard scan . --json --compliance-map
```

Details and caveats: [`docs/compliance-mapping.md`](docs/compliance-mapping.md)

## Phase 3 Readiness (Designed, Not Implemented)
- Policy-pack control mappings supported by reserved scanner extension types
- Evidence artifact descriptors reserved for signed bundles
- JSON schema versioned (`schema_version`) for future drift/comparison support
- AI output isolated from deterministic findings for compatibility with audit trails

## Example Output
See [`examples/sample-scan-output.txt`](examples/sample-scan-output.txt), [`examples/sample-explain-output.txt`](examples/sample-explain-output.txt), [`examples/sample-report.json`](examples/sample-report.json), [`examples/sample-report-compliance.json`](examples/sample-report-compliance.json), and [`examples/sample-explained-report.json`](examples/sample-explained-report.json).
