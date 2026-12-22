package backupfmt

import (
	"math"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// The domain gate for the size-cap arithmetic oracle (arith_cap_fuzz_test.go).
//
// Issue #5844 (limit+1 wrapping at MaxInt64 in DrainGzip, readCapped and
// stageEntry) is fixed, so the oracle now judges every cap including MaxInt64;
// the known-open gate and its TestArithCapKnownOpenStillOpen rows are gone.

// outsideReadCappedDomain names readCapped inputs no caller can produce, so
// the oracle skips them as out of domain rather than as known open.
func outsideReadCappedDomain(maxTotal, totalRead0 int64) string {
	if totalRead0 < 0 {
		return "out of domain: totalRead is a running byte count, never negative"
	}
	if !arithcheck.AddFits(maxTotal, -totalRead0) {
		// Needs maxTotal < 0; ExtractArchive replaces maxTotal <= 0 with the
		// default (reader.go), so readCapped never sees it.
		return "out of domain: maxTotal-totalRead does not fit in int64, needs maxTotal < 0, which ExtractArchive never passes"
	}
	return ""
}

func TestArithCapReadCappedDomainIsNarrow(t *testing.T) {
	if outsideReadCappedDomain(math.MinInt64, 1) == "" || outsideReadCappedDomain(0, -1) == "" {
		t.Error("maxTotal-totalRead below MinInt64 and a negative totalRead must be out of domain")
	}
	if outsideReadCappedDomain(math.MinInt64, 0) != "" || outsideReadCappedDomain(math.MinInt64+1, 1) != "" || outsideReadCappedDomain(math.MaxInt64, 0) != "" {
		t.Error("maxTotal-totalRead that fits must stay in domain")
	}
}
