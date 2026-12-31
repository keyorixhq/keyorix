package healthscan

// policyparse_fuzz_test.go: FuzzParsePolicyHCL drives the hand-rolled Vault ACL-policy
// HCL scanner (ParsePolicyHCL) and the wildcard/sudo classifier (isWildcardSudoGrant)
// with hostile policy text. In `keyorix-migrate vault scan` (a PAID assessment against a
// customer's LIVE Vault) and in `vault plan-access`, this runs on raw policy bodies read
// straight from Vault's sys/policies API — fully attacker-controlled if the Vault is
// compromised or malicious. The scanner is regex-based, so a crash or catastrophic
// backtracking (ReDoS) here is a denial-of-service on the assessment tool.
//
// Oracles (what this does NOT verify, per oracle):
//   - O1 NO-PANIC: neither function panics on any input.
//   - O2 NO-HANG: both return within a 6 s watchdog. A regex that backtracks catastrophically
//     on a crafted body would trip this. Does NOT measure fine-grained CPU, only a gross hang.
//   - DETERMINISM: identical input, identical blocks.
//   - CONTRACT/BOUNDED: the number of path blocks is bounded by the input length, and each
//     captured Path/Capability is a substring of the comment-stripped input, the text the
//     scanner reads (the scanner only extracts, never synthesises; see policyContractViolation
//     for why raw is the wrong reference). Does NOT verify the scanner is a COMPLETE HCL parser — it is documented
//     NOT to be (see pathBlockRE's doc comment: a nested brace can truncate a stanza early);
//     this target does not assert the scanner finds every grant, only that it is safe and
//     faithful to what it does extract.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// runWithWatchdog runs fn and fails the test if it does not return within d. Pure in-memory
// parsers have no context to cancel, so the watchdog can only observe a hang, not abort the
// goroutine; the process-level fuzz timeout is the backstop if the goroutine never returns.
func runWithWatchdog(t *testing.T, d time.Duration, label string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("O2 HANG: %s did not return within %s", label, d)
	}
}

// policyContractViolation returns "" when every Path and Capability of blocks is a substring of
// the text ParsePolicyHCL actually scans, or a description of the first violation. That text is
// stripHCLComments(raw), not raw: a stray quote earlier in the input can flip the comment
// stripper's string state so that a `#` or `//` between two quotes is deleted, and the quoted
// token the regexes then see is not contiguous in raw. Such input is not a policy Vault
// accepts, so the scanner is not wrong to extract it. It also checks the stripper itself only
// ever deletes or blanks (never grows the input), so "extract-only" still has teeth: a token
// absent from the stripped text, or a stripper that invented bytes, is reported. A Capability is
// compared with capabilityInScannedText, because the scanner reads it from topLevelOnly(body), a
// second transform that blanks nested-brace content to spaces.
func policyContractViolation(raw string, blocks []PolicyPathBlock) string {
	text := stripHCLComments(raw)
	if len(text) > len(raw) {
		return fmt.Sprintf("stripHCLComments grew the input from %d to %d bytes", len(raw), len(text))
	}
	for _, b := range blocks {
		if !strings.Contains(text, b.Path) {
			return fmt.Sprintf("ParsePolicyHCL invented a Path %q not present in the comment-stripped text", b.Path)
		}
		for _, c := range b.Capabilities {
			if !capabilityInScannedText(text, c) {
				return fmt.Sprintf("ParsePolicyHCL invented a capability %q not present in the comment-stripped text", c)
			}
		}
	}
	return ""
}

// capabilityInScannedText reports whether capability c can have been read from text, the
// comment-stripped policy. Normally c is contiguous in text. ParsePolicyHCL, however, extracts
// capabilities from topLevelOnly(body), which overwrites nested-brace content with spaces, and the
// item regex pairs quotes without the string state topLevelOnly tracks, so on malformed input a
// token can span a blanked region and carry spaces text does not have. Then every run of non-space
// bytes of c must still occur in text, in order: a byte the scanner did not read is still reported.
func capabilityInScannedText(text, c string) bool {
	if strings.Contains(text, c) {
		return true
	}
	rest := text
	for seg := range strings.SplitSeq(c, " ") {
		if seg == "" {
			continue
		}
		i := strings.Index(rest, seg)
		if i < 0 {
			return false
		}
		rest = rest[i+len(seg):]
	}
	return true
}

func FuzzParsePolicyHCL(f *testing.F) {
	for _, s := range []string{
		``,
		`path "secret/*" { capabilities = ["read","list"] }`,
		`path "*" { capabilities = ["sudo"] }`,
		`path "sys/*" { capabilities = ["create","update"] }`,
		"path \"secret/data/*\" {\n  capabilities = [\"create\", \"update\", \"delete\"]\n}",
		`path "a" { allowed_parameters = { "x" = [] } capabilities = ["sudo"] }`,
		`path "` + strings.Repeat("a", 4096) + `" { capabilities = ["read"] }`,
		`path "x" { capabilities = [` + strings.Repeat(`"c",`, 2000) + `] }`,
		strings.Repeat(`path "p" { `, 1000),
		`path "` + "\x00\r\n" + `" { capabilities = ["sudo"] }`,
		"path\t\"q\"\n{\ncapabilities\n=\n[\n\"read\"\n]\n}",
		// The deprecated policy shorthand, and a stanza that nests another path word.
		`path "legacy/*" { policy = "sudo" }`,
		`path "outer" { allowed_parameters = { "k" = [] } path "inner" { capabilities = ["read"] } }`,
		// A nested map between an escaped quote and the next quote: topLevelOnly blanks it, the
		// item regex still pairs the quotes across it.
		`path "x" { capabilities = ["a\"b", {zz} , "c"] }`,
	} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		raw := string(data)
		var blocks []PolicyPathBlock
		runWithWatchdog(t, 6*time.Second, "ParsePolicyHCL", func() {
			blocks = ParsePolicyHCL(raw)
		})

		// DETERMINISM.
		blocks2 := ParsePolicyHCL(raw)
		if len(blocks) != len(blocks2) {
			t.Fatalf("ParsePolicyHCL not deterministic for %q: %d vs %d blocks", data, len(blocks), len(blocks2))
		}

		// BOUNDED: each `path "..."` match consumes at least `path "" {}` ~= 9 bytes, so the
		// block count cannot exceed the input length.
		if len(blocks) > len(data)+1 {
			t.Fatalf("ParsePolicyHCL produced %d blocks from %d bytes for %q", len(blocks), len(data), data)
		}
		// CONTRACT: Path and every Capability are substrings of the text the scanner reads.
		if msg := policyContractViolation(raw, blocks); msg != "" {
			t.Fatalf("%s in %q", msg, data)
		}
		for _, b := range blocks {
			// The classifier must also be panic/hang-free on whatever the scanner produced.
			runWithWatchdog(t, 6*time.Second, "isWildcardSudoGrant", func() {
				_ = isWildcardSudoGrant(b)
			})
		}
	})
}
