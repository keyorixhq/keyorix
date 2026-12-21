package backupfmt

import (
	"math"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// The known-open gate for the size-cap arithmetic oracle (arith_cap_fuzz_test.go).
//
// The gated inputs are a real production defect, issue #5844: at a cap of
// exactly MaxInt64, io.LimitReader(r, limit+1) wraps to a negative bound and
// reads nothing. `admin restore --max-total-bytes 9223372036854775807` reaches
// DrainGzip that way and skips the gzip CRC/trailing-data check. The fix for
// #5844 deletes this gate and the TestArithCapKnownOpenStillOpen rows.

// knownOpenDrain names the DrainGzip limits the oracle does not judge: the
// ones whose limit+1 does not fit in int64. Narrow on purpose (exactly
// MaxInt64), logged on every skip, and TestArithCapKnownOpenStillOpen fails as
// soon as the behaviour is fixed, so the gate cannot outlive the fix.
func knownOpenDrain(limit int64) string {
	if !arithcheck.AddFits(limit, 1) {
		return "known open #5844: limit+1 wraps at MaxInt64 (production: admin restore --max-total-bytes 9223372036854775807 skips the gzip CRC/trailing-data check)"
	}
	return ""
}

// knownOpenReadCapped is the same gate for readCapped: the effective cap+1
// must fit. Call it only for inputs inside the caller domain
// (outsideReadCappedDomain returns "").
func knownOpenReadCapped(limit, maxTotal, totalRead0 int64) string {
	rem := max(maxTotal-totalRead0, 0)
	if !arithcheck.AddFits(min(rem, limit), 1) {
		return "known open #5844: effective cap+1 wraps at MaxInt64 (production: readCapped returns 0 bytes, nil)"
	}
	return ""
}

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

func TestArithCapKnownOpenGateIsNarrow(t *testing.T) {
	if knownOpenDrain(math.MaxInt64) == "" || knownOpenDrain(math.MaxInt64-1) != "" || knownOpenDrain(math.MinInt64) != "" {
		t.Error("knownOpenDrain must match exactly limit == MaxInt64")
	}
	if knownOpenReadCapped(math.MaxInt64, math.MaxInt64, 0) == "" {
		t.Error("effective cap MaxInt64 must be gated")
	}
	if knownOpenReadCapped(math.MaxInt64-1, math.MaxInt64, 0) != "" {
		t.Error("effective cap MaxInt64-1 must not be gated")
	}
	if outsideReadCappedDomain(math.MinInt64, 1) == "" || outsideReadCappedDomain(0, -1) == "" {
		t.Error("maxTotal-totalRead below MinInt64 and a negative totalRead must be out of domain")
	}
	if outsideReadCappedDomain(math.MinInt64, 0) != "" || outsideReadCappedDomain(math.MinInt64+1, 1) != "" || outsideReadCappedDomain(math.MaxInt64, 0) != "" {
		t.Error("maxTotal-totalRead that fits must stay in domain")
	}
}

// TestArithCapKnownOpenStillOpen fails when a gated input stops being
// reported: issue #5844 was fixed, so remove its gate and its row here.
func TestArithCapKnownOpenStillOpen(t *testing.T) {
	for name, err := range map[string]error{
		"DrainGzip limit+1":          drainGzipViolation(DrainGzip, math.MaxInt64, 5, true),
		"readCapped effective cap+1": readCappedViolation(readCapped, math.MaxInt64, math.MaxInt64, 0, 5),
	} {
		if err == nil {
			t.Errorf("%s no longer misbehaves (#5844 fixed?): delete its gate in knownOpenDrain/knownOpenReadCapped and this row", name)
		}
	}
}
