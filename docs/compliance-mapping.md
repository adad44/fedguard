# Compliance Mapping (NIST 800-53 / CMMC 2.0 / FedRAMP)

FedGuard now ships a lightweight compliance mapping catalog that links deterministic `rule_id` values to:

- **NIST SP 800-53 Rev. 5** controls
- **CMMC 2.0 Level 2** practices
- **FedRAMP** control families

## Scope and Intent

This mapping is designed for **report enrichment**, not formal authorization evidence.

- It helps teams triage findings against common control frameworks.
- It does **not** replace SSP authorship, assessor judgment, or package-level evidence review.
- Mappings are heuristic and may be one-to-many.

## Files

- Embedded catalog: `internal/compliance/mappings.json`
- Loader package: `internal/compliance/mappings.go`

## CLI Usage

Use `--compliance-map` with `scan` to attach mapping metadata to finding JSON:

```bash
fedguard scan . --json --compliance-map
```

When enabled, each finding may include:

- `compliance.nist_800_53`
- `compliance.cmmc_2_0`
- `compliance.fedramp_families`
- `compliance.confidence` (`high|medium|low`)

## Methodology

Mappings were derived by aligning each rule's deterministic detection intent to broadly corresponding controls/practices:

1. Identify the security objective implied by the rule (e.g., secret exposure, disabled logging).
2. Map to NIST 800-53 controls that typically govern that objective.
3. Map to CMMC 2.0 Level 2 practices with equivalent intent.
4. Map to FedRAMP control families for high-level package tracking.
5. Assign confidence based on directness of alignment.

## Confidence and Coverage Caveats

- **High confidence**: Direct objective alignment (e.g., logging disabled → AU family).
- **Medium confidence**: Reasonable alignment with contextual assumptions.
- **Low confidence**: Heuristic or indirect mappings (especially content heuristics).

Current coverage tracks built-in FedGuard rules only. If a rule has no catalog entry, no compliance object is added.

## Extending Mappings

1. Add/edit entries in `internal/compliance/mappings.json` under `rules.<RULE_ID>`.
2. Keep identifiers normalized to framework naming conventions used in current file.
3. Set `confidence` based on evidence strength.
4. Add or update an example JSON artifact under `examples/`.
5. Run tests:

```bash
go test ./...
```
