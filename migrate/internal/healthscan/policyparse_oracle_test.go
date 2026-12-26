package healthscan

import (
	"strings"
	"testing"
)

// TestPolicyContractOracleReadsCommentStrippedText pins the reference text of FuzzParsePolicyHCL's
// CONTRACT oracle. A stray leading quote flips stripHCLComments' string state, so the `#...` below
// is deleted although the quote pairing the regexes later use puts it inside a quoted token; the
// extracted Path or Capability then spans the deleted comment and is not contiguous in raw. The
// premise (the token really is absent from raw) is asserted too, so the test cannot go vacuous if
// the scanner changes.
func TestPolicyContractOracleReadsCommentStrippedText(t *testing.T) {
	cases := []struct {
		name, raw, wantPath, wantCap string
	}{
		{
			name:     "capability straddles deleted comment",
			raw:      "\"path \"p\" { capabilities = [\"a#x\nb\"] }",
			wantPath: "p",
			wantCap:  "a\nb",
		},
		{
			name:     "path straddles deleted comment",
			raw:      "\"path \"p#x\nq\" { capabilities = [\"read\"] }",
			wantPath: "p\nq",
			wantCap:  "read",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blocks := ParsePolicyHCL(tc.raw)
			if len(blocks) != 1 || blocks[0].Path != tc.wantPath || len(blocks[0].Capabilities) != 1 || blocks[0].Capabilities[0] != tc.wantCap {
				t.Fatalf("premise changed: ParsePolicyHCL(%q) = %+v, want path %q cap %q", tc.raw, blocks, tc.wantPath, tc.wantCap)
			}
			if strings.Contains(tc.raw, tc.wantPath) && strings.Contains(tc.raw, tc.wantCap) {
				t.Fatalf("premise changed: path and capability are both contiguous in raw %q", tc.raw)
			}
			if msg := policyContractViolation(tc.raw, blocks); msg != "" {
				t.Fatalf("oracle rejects a token the scanner legitimately read: %s", msg)
			}
		})
	}
}

// TestPolicyContractOracleStillCatchesInvention shows the reworked oracle is not vacuous: a token
// that is in neither the raw nor the stripped text, or a token that exists only inside a comment
// the scanner deleted, is still reported.
func TestPolicyContractOracleStillCatchesInvention(t *testing.T) {
	raw := `path "p" { capabilities = ["read"] } # sudo`
	cases := map[string][]PolicyPathBlock{
		"invented capability": {{Path: "p", Capabilities: []string{"write"}}},
		"invented path":       {{Path: "q", Capabilities: []string{"read"}}},
		"comment-only token":  {{Path: "p", Capabilities: []string{"sudo"}}},
	}
	for name, blocks := range cases {
		t.Run(name, func(t *testing.T) {
			if policyContractViolation(raw, blocks) == "" {
				t.Fatalf("oracle accepted %+v for %q", blocks, raw)
			}
		})
	}
	if msg := policyContractViolation(raw, ParsePolicyHCL(raw)); msg != "" {
		t.Fatalf("oracle rejects the scanner's own faithful output: %s", msg)
	}
}
