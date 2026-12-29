package backupfmt

import (
	"archive/tar"
	"math"
	"testing"
)

// Red proof for the readCapped size-cap arithmetic oracle (arith_cap_fuzz_test.go).
// The DrainGzip half moved to internal/backupfmt/gzipdrain with the function.

// The planted variant narrows the cap to 32 bits before use, the defect the
// oracle is meant to find. It only differs from production for caps >= 1<<32.

func readCappedPlantedNarrow(tr *tar.Reader, limit, maxTotal int64, totalRead *int64, name string) ([]byte, error) {
	return readCapped(tr, int64(uint32(limit)), maxTotal, totalRead, name) // #nosec G115 -- planted defect
}

// oldHarnessCaps are the caps the pre-existing archive harnesses pass to
// ExtractArchive (reader_fuzz_test.go, resguard_pilot_fuzz_test.go,
// i6_oldarchive_fuzz_test.go, extract_integrity_fuzz_test.go): all below 1<<32.
var oldHarnessCaps = []int64{1 << 12, 1 << 14, 64 << 10, 1 << 20, 1 << 23, 1 << 24}

// TestArithCapOracleKillsPlantedNarrowing is the red proof: with the cap
// narrowed to 32 bits, the caps the old harnesses use never show it, and the
// boundary seeds do.
func TestArithCapOracleKillsPlantedNarrowing(t *testing.T) {
	for _, limit := range oldHarnessCaps {
		for _, n := range []int{0, 5} {
			if err := readCappedViolation(readCappedPlantedNarrow, limit, 1<<62, 0, n); err != nil {
				t.Errorf("old-harness cap %d: planted readCapped already reported: %v", limit, err)
			}
		}
	}
	var readKills int
	for _, limit := range arithCapSeeds() {
		if readCappedViolation(readCappedPlantedNarrow, limit, math.MaxInt64-1, 0, 5) != nil {
			readKills++
		}
	}
	if readKills == 0 {
		t.Fatalf("boundary seeds did not expose the planted narrowing in readCapped")
	}
	t.Logf("planted 32-bit cap narrowing: caught by %d readCapped boundary seeds, by none of the %d old-harness caps",
		readKills, len(oldHarnessCaps))
}

// TestArithCapOracleQuietOnProduction: every boundary seed outside the gate is
// accepted or refused exactly as the math/big reference says, MaxInt64
// included. (The fuzz targets run the same seeds; this keeps a failure visible
// by name.)
func TestArithCapOracleQuietOnProduction(t *testing.T) {
	for _, limit := range arithCapSeeds() {
		for _, maxTotal := range []int64{math.MaxInt64 - 1, math.MaxInt64} {
			if err := readCappedViolation(readCapped, limit, maxTotal, 0, 5); err != nil {
				t.Error(err)
			}
		}
	}
}
