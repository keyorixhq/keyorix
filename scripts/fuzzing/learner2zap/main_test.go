package main

import "testing"

func TestCleartextWarning(t *testing.T) {
	for _, c := range []struct {
		base string
		warn bool
	}{
		{"http://127.0.0.1:8080", false},
		{"http://localhost:8080", false},
		{"http://[::1]:8080", false},
		{"https://keyorix.example.com", false},
		{"http://keyorix.example.com", true},
		{"http://10.0.0.5:8080", true},
	} {
		if got := cleartextWarning(c.base) != ""; got != c.warn {
			t.Errorf("cleartextWarning(%q) warns = %v, want %v", c.base, got, c.warn)
		}
	}
}
