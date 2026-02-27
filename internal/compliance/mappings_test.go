package compliance

import "testing"

func TestLoadDefaultCatalog(t *testing.T) {
	catalog, err := LoadDefaultCatalog()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	if catalog.SchemaVersion == "" {
		t.Fatalf("expected schema version")
	}
	if len(catalog.Rules) < 10 {
		t.Fatalf("expected populated rules, got %d", len(catalog.Rules))
	}
	if _, ok := catalog.Rules["FG-SEC-004"]; !ok {
		t.Fatalf("expected FG-SEC-004 mapping")
	}
}
