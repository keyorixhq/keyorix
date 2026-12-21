package backupfmt

import (
	"math"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// The known-open gate for the size-cap arithmetic oracle (arith_cap_fuzz_test.go).

// knownOpenDrain names the DrainGzip limits the oracle does not judge: the
// ones whose limit+1 does not fit in int64. Narrow on purpose (exactly
// MaxInt64), logged on every skip, and TestArithCapKnownOpenStillOpen fails as
// soon as the behaviour is fixed, so the gate cannot outlive the fix.
func knownOpenDrain(limit int64) string {
	if !arithcheck.AddFits(limit, 1) {
		return "known open: limit+1 does not fit in int64"
	}
	return ""
}

// knownOpenReadCapped is the same gate for readCapped: the running remainder
// maxTotal-totalRead must fit, and the effective cap+1 must fit.
func knownOpenReadCapped(limit, maxTotal, totalRead0 int64) string {
	if !arithcheck.AddFits(maxTotal, -totalRead0) {
		return "known open: maxTotal-totalRead does not fit in int64"
	}
	rem := max(maxTotal-totalRead0, 0)
	if !arithcheck.AddFits(min(rem, limit), 1) {
		return "known open: effective cap+1 does not fit in int64"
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
	if knownOpenReadCapped(127, math.MinInt64, 1) == "" {
		t.Error("maxTotal-totalRead below MinInt64 must be gated")
	}
	if knownOpenReadCapped(127, math.MinInt64, 0) != "" || knownOpenReadCapped(127, math.MinInt64+1, 1) != "" {
		t.Error("maxTotal-totalRead that fits must not be gated")
	}
}

// TestArithCapKnownOpenStillOpen fails when a gated input stops being
// reported: the behaviour was fixed, so remove its gate and its row here.
func TestArithCapKnownOpenStillOpen(t *testing.T) {
	for name, err := range map[string]error{
		"DrainGzip limit+1":             drainGzipViolation(DrainGzip, math.MaxInt64, 5, true),
		"readCapped effective cap+1":    readCappedViolation(readCapped, math.MaxInt64, math.MaxInt64, 0, 5),
		"readCapped maxTotal-totalRead": readCappedViolation(readCapped, 127, math.MinInt64, 1, 5),
	} {
		if err == nil {
			t.Errorf("%s no longer misbehaves: delete its gate in knownOpenDrain/knownOpenReadCapped and this row", name)
		}
	}
}
