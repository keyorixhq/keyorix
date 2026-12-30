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

// TestPolicyContractOracleToleratesBlankedNestedRegion pins the second transform between the
// comment-stripped text and a capability: the scanner reads topLevelOnly(body), which blanks the
// nested {zz} to spaces, while the item regex pairs the quotes around it (the escaped quote does not
// toggle topLevelOnly's string state but does count for the regex). The token then holds spaces the
// stripped text does not. The premise is asserted so the test cannot go vacuous.
func TestPolicyContractOracleToleratesBlankedNestedRegion(t *testing.T) {
	raw := `path "x" { capabilities = ["a\"b", {zz} , "c"] }`
	blocks := ParsePolicyHCL(raw)
	if len(blocks) != 1 || len(blocks[0].Capabilities) != 2 {
		t.Fatalf("premise changed: ParsePolicyHCL(%q) = %+v, want one block with two capabilities", raw, blocks)
	}
	blanked := blocks[0].Capabilities[1]
	if strings.Contains(stripHCLComments(raw), blanked) || !strings.Contains(blanked, "  ") {
		t.Fatalf("premise changed: capability %q is contiguous in the stripped text or holds no blanked run", blanked)
	}
	if msg := policyContractViolation(raw, blocks); msg != "" {
		t.Fatalf("oracle rejects a token the scanner legitimately read: %s", msg)
	}
}

// TestCapabilityInScannedTextStillCatchesInvention keeps the blanking tolerance from going vacuous:
// a token with a byte the text lacks, or with its pieces out of order, is still rejected.
func TestCapabilityInScannedTextStillCatchesInvention(t *testing.T) {
	text := `path "x" { capabilities = ["read", {zz} , "write"] }`
	for name, tc := range map[string]struct {
		capability string
		want       bool
	}{
		"contiguous":              {"read", true},
		"blanked run":             {"read       write", true},
		"invented byte":           {"read   Q", false},
		"invented byte, no space": {"readQ", false},
		"pieces out of order":     {"write   read", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := capabilityInScannedText(text, tc.capability); got != tc.want {
				t.Fatalf("capabilityInScannedText(%q, %q) = %v, want %v", text, tc.capability, got, tc.want)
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
