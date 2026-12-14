package authzdiff

import (
	"strings"
	"testing"
)

// The failure text of TestMatrixIsCurrent is what a merge-queue failure shows
// the author. It must name the stale file, the command that fixes it and the
// operations that changed, so the fix does not start with a hunt through a raw
// JSON diff. The fixture is the real queue failure of 2026-12-13: the list
// handler stopped reaching two core entry points while matrix.json still named
// them.
func TestStaleMessageNamesFileCommandAndOperations(t *testing.T) {
	committed := `{
  "ops": [
    {"key": "REST GET /api/v1/secrets", "core_entries": ["ListSecretsInScope", "ListSecretsInScopeWithSharingInfo", "ListSecretsWithSharingInfo"], "guard_reach": ["Authorize"]},
    {"key": "REST POST /api/v1/secrets", "core_entries": ["CreateSecret"], "guard_reach": ["Authorize"]}
  ],
  "rows": [
    {"core": "ListSecretsWithSharingInfo", "rest": ["REST GET /api/v1/secrets"], "core_refusal": "typed"}
  ]
}
`
	generated := `{
  "ops": [
    {"key": "REST GET /api/v1/secrets", "core_entries": ["ListSecretsInScope"], "guard_reach": ["Authorize"]},
    {"key": "REST POST /api/v1/secrets", "core_entries": ["CreateSecret"], "guard_reach": ["Authorize"]}
  ],
  "rows": []
}
`
	msg := staleMessage("matrix.json", committed, generated)
	for _, want := range []string{
		"server/authzdiff/matrix.json is stale",
		matrixRegenCmd,
		`op "REST GET /api/v1/secrets" field core_entries: -ListSecretsInScopeWithSharingInfo -ListSecretsWithSharingInfo`,
		`core row "ListSecretsWithSharingInfo": in the committed matrix, no longer derived`,
		"First differing lines:",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("stale message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "REST POST /api/v1/secrets") {
		t.Errorf("an unchanged operation is named as stale:\n%s", msg)
	}
}

// MATRIX.md is rendered text, not JSON: the message still names the file and the
// command, and just has no per-operation list.
func TestStaleMessageForMarkdownStillNamesFileAndCommand(t *testing.T) {
	msg := staleMessage("MATRIX.md", "a\nb\n", "a\nc\n")
	for _, want := range []string{"server/authzdiff/MATRIX.md is stale", matrixRegenCmd, "committed: b", "generated: c"} {
		if !strings.Contains(msg, want) {
			t.Errorf("stale message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "Entries that differ") {
		t.Errorf("a markdown diff must not claim per-entry detail:\n%s", msg)
	}
}

// Same elements in another order is reported as such, not as an empty change.
func TestDescribeChangeOrderOnly(t *testing.T) {
	got := describeChange([]any{"a", "b"}, []any{"b", "a"})
	if got != "same elements, different order" {
		t.Fatalf("got %q", got)
	}
}
