package machinetypes

import (
	"slices"
	"testing"
)

func TestAll_NoEmptyNoDuplicate(t *testing.T) {
	seen := map[string]bool{}
	for _, typ := range All {
		if typ == "" {
			t.Fatal("empty type in All")
		}
		if seen[typ] {
			t.Fatalf("duplicate type %q in All", typ)
		}
		seen[typ] = true
	}
}

func TestValid(t *testing.T) {
	for _, typ := range []string{"ci", "k8s", "service", "automation", "other", "node", "agent"} {
		if !Valid(typ) {
			t.Errorf("Valid(%q) = false", typ)
		}
	}
	for _, typ := range []string{"", "robot", "CI", " ci", "ci|k8s"} {
		if Valid(typ) {
			t.Errorf("Valid(%q) = true", typ)
		}
	}
}

func TestRenderings(t *testing.T) {
	if got, want := Usage(), "ci | k8s | service | automation | other | node | agent"; got != want {
		t.Errorf("Usage() = %q, want %q", got, want)
	}
	if got, want := Pipe(), "ci|k8s|service|automation|other|node|agent"; got != want {
		t.Errorf("Pipe() = %q, want %q", got, want)
	}
	if !slices.Contains(All, "node") || !slices.Contains(All, "agent") {
		t.Error("All must include node and agent (#5822)")
	}
}
