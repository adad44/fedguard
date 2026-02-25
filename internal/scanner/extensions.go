package scanner

// PolicyControlMapping is reserved for future policy packs (NIST/CMMC mappings).
type PolicyControlMapping struct {
	Pack      string
	ControlID string
	RuleID    string
	Title     string
}

// ArtifactDescriptor is reserved for future signed evidence bundle outputs.
type ArtifactDescriptor struct {
	Type      string
	Path      string
	Checksum  string
	Signature string
}
