package compliance

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed mappings.json
var mappingsJSON []byte

type Catalog struct {
	SchemaVersion     string                 `json:"schema_version"`
	FrameworkVersions map[string]string      `json:"framework_versions"`
	Methodology       string                 `json:"methodology"`
	Rules             map[string]RuleMapping `json:"rules"`
}

type RuleMapping struct {
	NIST80053       []string `json:"nist_800_53"`
	CMMC20          []string `json:"cmmc_2_0"`
	FedRAMPFamilies []string `json:"fedramp_families"`
	Confidence      string   `json:"confidence"`
}

func LoadDefaultCatalog() (Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(mappingsJSON, &c); err != nil {
		return Catalog{}, fmt.Errorf("parse embedded compliance mappings: %w", err)
	}
	return c, nil
}
