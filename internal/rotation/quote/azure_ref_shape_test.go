package quote

import (
	"strings"
	"testing"
)

const (
	guidA = "11111111-2222-3333-4444-555555555555"
	guidB = "99999999-2222-3333-4444-555555555555"
)

// TestValidateAzureRef_BareGUIDShapeOnly: the error text promises a bare GUID, so
// only that shape passes. Every row except the valid GUIDs is refused with the
// bare-GUID error before allowed_refs is consulted, including characters the old
// "/?#%" denylist let through (spaces, dots, control bytes, backslash, braces,
// non-ASCII, wrong grouping).
func TestValidateAzureRef_BareGUIDShapeOnly(t *testing.T) {
	allowed := []string{"11111111-"}
	for _, tc := range []struct {
		name string
		ref  string
		ok   bool
	}{
		{"lowercase guid", guidA, true},
		{"uppercase guid", strings.ToUpper("11111111-aaaa-bbbb-cccc-dddddddddddd"), true},
		{"mixed case guid", "11111111-aAaA-bBbB-cCcC-dDdDdDdDdDdD", true},

		{"path traversal", guidA + "/../" + guidB, false},
		{"query", guidA + "?x=1", false},
		{"fragment", guidA + "#frag", false},
		{"percent encoded", guidA + "%2f", false},
		{"trailing space", guidA + " ", false},
		{"leading space", " " + guidA, false},
		{"embedded space", "11111111-2222-3333-4444-5555 5555555", false},
		{"trailing dot", guidA + ".", false},
		{"dot segment", guidA + "/./", false},
		{"backslash", guidA + `\..\x`, false},
		{"newline suffix", guidA + "\n", false},
		{"carriage return", guidA + "\r", false},
		{"nul suffix", guidA + "\x00", false},
		{"tab", guidA + "\t", false},
		{"semicolon matrix param", guidA + ";x=1", false},
		{"at sign userinfo", guidA + "@evil.example", false},
		{"colon", guidA + ":443", false},
		{"braces", "{" + guidA + "}", false},
		{"urn prefix", "urn:uuid:" + guidA, false},
		{"no hyphens", "11111111222233334444555555555555", false},
		{"wrong grouping", "1111111-12222-3333-4444-555555555555", false},
		{"too short", guidA[:35], false},
		{"too long", guidA + "0", false},
		{"non-hex digit", "1111111g-2222-3333-4444-555555555555", false},
		{"non-ascii digit", "1111111١-2222-3333-4444-555555555555", false},
		{"unicode hyphen", "11111111‐2222-3333-4444-555555555555", false},
		{"prefix only", "11111111-", false},
		{"allowed prefix with text", "11111111-app", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAzureRef("b", tc.ref, allowed)
			if tc.ok && err != nil {
				t.Fatalf("ValidateAzureRef(%q) = %v, want nil", tc.ref, err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatalf("ValidateAzureRef(%q) accepted a non-GUID ref", tc.ref)
				}
				if tc.ref != "" && !strings.Contains(err.Error(), "must be a bare GUID") {
					t.Fatalf("ValidateAzureRef(%q) = %v, want the bare-GUID error", tc.ref, err)
				}
			}
		})
	}
}

// TestValidateAzureRef_AllowedRefsUnchanged: for a well-formed GUID the allowed_refs
// rules are exactly what they were (fail closed with none, prefix match otherwise).
func TestValidateAzureRef_AllowedRefsUnchanged(t *testing.T) {
	if err := ValidateAzureRef("b", guidA, nil); err == nil || !strings.Contains(err.Error(), "no allowed_refs") {
		t.Fatalf("no allowed_refs must fail closed, got %v", err)
	}
	if err := ValidateAzureRef("b", guidA, []string{guidA}); err != nil {
		t.Fatalf("exact entry must be accepted: %v", err)
	}
	if err := ValidateAzureRef("b", guidA, []string{"11111111-"}); err != nil {
		t.Fatalf("prefix entry must be accepted: %v", err)
	}
	if err := ValidateAzureRef("b", guidB, []string{"11111111-"}); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("a GUID outside allowed_refs must be refused, got %v", err)
	}
}
