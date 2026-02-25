package rules

import (
	"testing"

	"fedguard/internal/report"
)

func TestSecretPatternRuleDetectsPrivateKey(t *testing.T) {
	rule := SecretPatternRule{}
	ctx := FileContext{
		FilePath: "secrets.env",
		Ext:      ".env",
		Name:     "secrets.env",
		Content:  "-----BEGIN PRIVATE KEY-----\nabc\n",
		Lines:    []string{"-----BEGIN PRIVATE KEY-----", "abc"},
	}

	findings := rule.Evaluate(ctx)
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	found := false
	for _, f := range findings {
		if f.RuleID == "FG-SEC-004" && f.Severity == report.SeverityCritical {
			found = true
		}
	}
	if !found {
		t.Fatal("expected private key critical finding")
	}
}

func TestAccessControlRuleDetectsAnonymousAccess(t *testing.T) {
	rule := AccessControlRule{}
	ctx := FileContext{
		FilePath: "app.yaml",
		Ext:      ".yaml",
		Name:     "app.yaml",
		Content:  "allow_anonymous: true\n",
		Lines:    []string{"allow_anonymous: true"},
	}

	findings := rule.Evaluate(ctx)
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	found := false
	for _, f := range findings {
		if f.RuleID == "FG-ACC-002" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected anonymous-access finding")
	}
}
