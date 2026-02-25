package scanner

import "testing"

func TestIsSupportedFile(t *testing.T) {
	cases := map[string]bool{
		"main.go":         true,
		"config.yaml":     true,
		".env":            true,
		".env.local":      true,
		"Dockerfile":      true,
		"Dockerfile.api":  true,
		"archive.zip":     false,
		"image.png":       false,
	}

	for name, expected := range cases {
		if got := isSupportedFile(name); got != expected {
			t.Fatalf("isSupportedFile(%q)=%v want %v", name, got, expected)
		}
	}
}

func TestIsLikelyBinary(t *testing.T) {
	if isLikelyBinary([]byte("plain text")) {
		t.Fatal("text should not be binary")
	}
	if !isLikelyBinary([]byte{0x01, 0x00, 0x02}) {
		t.Fatal("nul byte content should be binary-like")
	}
}
