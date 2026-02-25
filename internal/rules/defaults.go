package rules

// DefaultRules returns the built-in deterministic rule set.
func DefaultRules() []Rule {
	return []Rule{
		SecretPatternRule{},
		EncryptionRule{},
		LoggingRule{},
		AccessControlRule{},
	}
}
