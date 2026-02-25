package ai

import "testing"

func TestValidateHostLoopbackOnly(t *testing.T) {
	host, err := validateHost("http://127.0.0.1:11434", false)
	if err != nil {
		t.Fatalf("expected loopback host allowed, got error: %v", err)
	}
	if host == "" {
		t.Fatal("expected normalized host")
	}

	if _, err := validateHost("http://10.0.0.10:11434", false); err == nil {
		t.Fatal("expected non-loopback host rejection")
	}

	if _, err := validateHost("http://10.0.0.10:11434", true); err == nil {
		t.Fatal("expected non-loopback host rejection with --no-network")
	}
}
