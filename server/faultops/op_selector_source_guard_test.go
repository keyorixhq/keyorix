package faultops

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// opSelectorSourceAllowed are the files that may take `% len(opCatalog)`
// themselves, each with a selector wide enough to have a row in opSelectors
// (op_selector_test.go), which watches its headroom.
var opSelectorSourceAllowed = map[string]string{
	"fuzz_io_fault_operations_test.go": "two-byte op selector (data[0:2]); opSelectors row FuzzIOFaultOperations",
}

var (
	// A legacy FuzzStorageFaultOperations input built by hand: byte(opIdx)
	// wraps from op 256 on, so it must come from encodeLegacyFuzzOp.
	handBuiltLegacyInput = regexp.MustCompile(`\[\]byte\{byte\(\w+\), byte\(\w+ >> 8\), byte\(\w+\)`)
	// An op picked by a raw modulo on the catalogue length.
	rawOpCatalogModulo = regexp.MustCompile(`%\s*len\(opCatalog\)`)
)

// TestOpCatalogSelectorsGoThroughTheWideDecoder fails on a new place that
// selects from opCatalog with a selector it does not know is wide enough: a
// hand-built legacy input (use encodeLegacyFuzzOp) or a raw
// `% len(opCatalog)` (use legacyOpIndex, or add a selector of at least two
// bytes to opSelectorSourceAllowed and a row to opSelectors).
//
// What it does not see: a selector over opCatalog written without either shape
// (for example a uint8 fuzz argument indexing a copy of the catalogue), and
// selectors over the other tables; opSelectors lists those by hand.
func TestOpCatalogSelectorsGoThroughTheWideDecoder(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 50 {
		t.Fatalf("found only %d test files: run from server/faultops", len(files))
	}
	var bad []string
	for _, f := range files {
		if f == "op_selector_test.go" || f == "op_selector_source_guard_test.go" {
			continue // the encoder itself, and this guard's patterns
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "//") {
				continue
			}
			if handBuiltLegacyInput.MatchString(code) {
				bad = append(bad, f+":"+strconv.Itoa(i+1)+": hand-built legacy input; byte(opIdx) wraps from op 256 on, use encodeLegacyFuzzOp")
			}
			if _, ok := opSelectorSourceAllowed[f]; !ok && rawOpCatalogModulo.MatchString(code) {
				bad = append(bad, f+":"+strconv.Itoa(i+1)+": raw % len(opCatalog); a one-byte selector never reaches op 256+, use legacyOpIndex")
			}
		}
	}
	if len(bad) > 0 {
		t.Fatalf("opCatalog selectors that stop at 256 ops (op_selector_test.go explains the layout):\n%s", strings.Join(bad, "\n"))
	}
}
