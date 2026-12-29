// op_selector_test.go widens the legacy (index-addressed) op selector of
// FuzzStorageFaultOperations past 256 operations without changing what any
// existing input selects (OPIDX-WIDE-1).
//
// The legacy layout (decodeFuzzOp) picked the op from ONE byte,
// `data[0] % len(opCatalog)`, so from opCatalog's 257th entry on the new ops
// were never selected, and every seed loop that wrote byte(opIdx) wrapped
// silently. The layout is now
//
//	[opLo, methodIdxHi, methodIdxLo, nth, kind, opPage]
//
// with the op index decoded by legacyOpIndex: opPage (byte 5, absent = 0)
// picks a 256-op page, opLo the op inside it, and an index past the end of the
// catalogue falls back to the old `opLo % len(opCatalog)`. Consequences:
//
//   - While the catalogue has at most 256 ops there is one page, so every
//     input of any length decodes exactly as before: the old formula is the
//     only one used. TestLegacyOpIndex_UpTo256OpsEveryInputKeepsItsOp checks
//     all 65536 (opLo, opPage) pairs for every size 1..256.
//   - Past 256 ops, an input selects op 256*page+opLo only if that op exists
//     and the old formula could not reach it (old reachable set: 0..255); any
//     other input keeps the old formula. The inputs that move are those whose
//     byte 5 picks a nonzero page; before the change no input could select
//     those ops at all.
//   - The mutator reaches the new range from five-byte seeds by appending or
//     changing one byte; TestLegacyOpIndex_ReachesEveryOp checks the reachable
//     set covers every op for sizes up to legacyOpIndexLimit.
//
// The v2 key-addressed layout (seed_v2_test.go) is unchanged: it never had the
// limit, and decodeFuzzOpAny still prefers it.
package faultops

import (
	"fmt"
	"strings"
	"testing"
)

// legacyOpPageByte is the input byte that picks the 256-op page.
const legacyOpPageByte = 5

// legacyOpIndexLimit is how many ops legacyOpIndex can address: 256 pages of 256.
const legacyOpIndexLimit = 256 * 256

// legacyOpIndex decodes an op index from its low byte and page byte for a
// catalogue of n ops (n > 0). See the file comment for why it preserves every
// existing input.
func legacyOpIndex(lo, page byte, n int) int {
	if pages := (n + 255) / 256; pages > 1 {
		if idx := int(page)%pages*256 + int(lo); idx < n {
			return idx
		}
	}
	return int(lo) % n
}

// encodeLegacyFuzzOp is the one encoder of the legacy layout. An op below 256
// gets the historical five bytes (so seeds built here are byte-identical to
// the ones committed before the page byte existed); a higher op gets the page
// byte as well.
func encodeLegacyFuzzOp(opIdx, methodIdx, nth int, kind byte) []byte {
	out := []byte{byte(opIdx), byte(methodIdx >> 8), byte(methodIdx), byte(nth - 1), kind}
	if opIdx >= 256 {
		out = append(out, byte(opIdx>>8))
	}
	return out
}

func TestLegacyOpIndex_UpTo256OpsEveryInputKeepsItsOp(t *testing.T) {
	for n := 1; n <= 256; n++ {
		for lo := range 256 {
			for page := range 256 {
				if got, want := legacyOpIndex(byte(lo), byte(page), n), lo%n; got != want {
					t.Fatalf("n=%d lo=%d page=%d: decodes to op %d, the one-byte layout selected %d", n, lo, page, got, want)
				}
			}
		}
	}
}

func TestLegacyOpIndex_ReachesEveryOp(t *testing.T) {
	for _, n := range []int{1, 252, 256, 257, 300, 511, 512, 513, 1000, 4097, legacyOpIndexLimit - 1, legacyOpIndexLimit} {
		seen := make([]bool, n)
		for lo := range 256 {
			for page := range 256 {
				idx := legacyOpIndex(byte(lo), byte(page), n)
				if idx < 0 || idx >= n {
					t.Fatalf("n=%d lo=%d page=%d: index %d out of range", n, lo, page, idx)
				}
				seen[idx] = true
			}
		}
		for i, ok := range seen {
			if !ok {
				t.Fatalf("n=%d: op %d is unreachable from any input", n, i)
			}
		}
		// Old inputs with no page byte keep the old meaning at every size.
		for lo := range 256 {
			if got, want := legacyOpIndex(byte(lo), 0, n), lo%n; got != want {
				t.Fatalf("n=%d lo=%d without a page byte: op %d, want %d", n, lo, got, want)
			}
		}
	}
}

// TestEncodeLegacyFuzzOp_RoundTrip decodes every op of a catalogue padded past
// 256 entries through decodeFuzzOpWith, and checks an op below 256 still
// encodes to the five historical bytes.
func TestEncodeLegacyFuzzOp_RoundTrip(t *testing.T) {
	methods := storageInterfaceMethodNames()
	for _, n := range []int{len(opCatalog), 600} {
		for op := range n {
			mi := op % len(methods)
			data := encodeLegacyFuzzOp(op, mi, 3, 2)
			d, ok := decodeFuzzOpWith(data, n, methods)
			if !ok || d.opIndex != op || d.methodName != methods[mi] || d.nthCall != 3 || d.kind != faultKinds[2] {
				t.Fatalf("n=%d op=%d: %x decodes to %+v", n, op, data, d)
			}
			if op < 256 && len(data) != 5 {
				t.Fatalf("op %d encodes to %d bytes, want the historical 5", op, len(data))
			}
		}
	}
}

// opSelector is one place a fuzz input picks an entry from a table that grows.
type opSelector struct {
	where string // fuzz target and the bytes that select
	size  int    // table size today
	limit int    // entries the selector can address
	fix   string // what to do when it gets close
}

// selectorHeadroom is how close to its limit a table may get before
// TestOpSelectorHeadroom fails: it fails while there is still room for this
// many more entries, not after the first one is lost.
const selectorHeadroom = 16

func opSelectors() []opSelector {
	methods := len(storageInterfaceMethodNames())
	const oneByte = "widen the selector the way legacyOpIndex does (a page byte that is 0 in every existing input, an index past the table falling back to the old modulo) and extend its seed loop"
	return []opSelector{
		{"FuzzStorageFaultOperations op (data[0] + page data[5])", len(opCatalog), legacyOpIndexLimit, "add a second page byte to legacyOpIndex"},
		{"FuzzStorageFaultOperations method (data[1:3])", methods, 1 << 16, "add a third method byte"},
		{"FuzzIOFaultOperations op (data[0:2])", len(opCatalog), 1 << 16, "add a third op byte"},
		{"FuzzAuditStateDiff catalog step (data[1] + page data[2]>>1)", len(opCatalog), 128 * 256, "take the page from a wider byte"},
		{"FuzzAuditStateDiff mixed-principal step (data[1])", len(m1Ops), 256, oneByte},
		{"FuzzMixedPrincipalAuthority / FuzzDeniedOpAuditNeverSuccess op (data[1])", len(m1Ops), 256, oneByte},
		{"FuzzOwedAuditRevocations op (data[0])", len(owedAuditScopedOps()), 256, oneByte},
		{"FuzzCanaryLeakUnderFault op (opSel uint8)", len(secretTouchingOps()), 256, "make opSel a uint16 (new corpus type) or " + oneByte},
		{"FuzzPanicDumpCanary / FuzzPanicDumpCanaryPG op (opSel uint8)", len(panicDumpOps), 256, "make opSel a uint16 (new corpus type) or " + oneByte},
	}
}

// selectorHeadroomProblems returns one line per selector whose table is within
// selectorHeadroom entries of what it can address.
func selectorHeadroomProblems(sels []opSelector) []string {
	var out []string
	for _, s := range sels {
		if s.size > s.limit-selectorHeadroom {
			out = append(out, fmt.Sprintf("%s: the table has %d entries and the selector addresses %d; past %d new entries are never selected and seed loops wrap silently. Fix before adding more: %s",
				s.where, s.size, s.limit, s.limit, s.fix))
		}
	}
	return out
}

// TestOpSelectorHeadroom fails while every table still fits, as soon as one of
// them is within selectorHeadroom entries of its selector's limit.
func TestOpSelectorHeadroom(t *testing.T) {
	if p := selectorHeadroomProblems(opSelectors()); len(p) > 0 {
		t.Fatal(strings.Join(p, "\n"))
	}
}

// TestOpSelectorHeadroom_RedOnPaddedCatalogue is the red proof: the same check
// fails for a catalogue padded to the edge of each selector's limit, and passes
// one entry before it.
func TestOpSelectorHeadroom_RedOnPaddedCatalogue(t *testing.T) {
	padded := append([]operation(nil), opCatalog...)
	for _, s := range opSelectors() {
		edge := s.limit - selectorHeadroom
		for len(padded) < edge+1 {
			padded = append(padded, operation{Key: fmt.Sprintf("PAD %d", len(padded))})
		}
		if p := selectorHeadroomProblems([]opSelector{{s.where, len(padded[:edge]), s.limit, s.fix}}); len(p) != 0 {
			t.Fatalf("%s: %d entries already fails: %v", s.where, edge, p)
		}
		if p := selectorHeadroomProblems([]opSelector{{s.where, len(padded[:edge+1]), s.limit, s.fix}}); len(p) != 1 {
			t.Fatalf("%s: a catalogue padded to %d entries does not fail the headroom check", s.where, edge+1)
		}
	}
}
