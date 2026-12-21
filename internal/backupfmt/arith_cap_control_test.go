package backupfmt

import (
	"archive/tar"
	"compress/gzip"
	"math"
	"testing"
)

// Red proof for the size-cap arithmetic oracle (arith_cap_fuzz_test.go).

// The planted variants narrow the cap to 32 bits before use, the defect the
// oracle is meant to find. They only differ from production for caps >= 1<<32.

func drainGzipPlantedNarrow(gz *gzip.Reader, limit int64) error {
	return DrainGzip(gz, int64(uint32(limit))) // #nosec G115 -- planted defect
}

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
			if err := drainGzipViolation(drainGzipPlantedNarrow, limit, n, true); err != nil {
				t.Errorf("old-harness cap %d: planted DrainGzip already reported: %v", limit, err)
			}
			if err := readCappedViolation(readCappedPlantedNarrow, limit, 1<<62, 0, n); err != nil {
				t.Errorf("old-harness cap %d: planted readCapped already reported: %v", limit, err)
			}
		}
	}
	var drainKills, readKills int
	for _, limit := range arithCapSeeds() {
		if knownOpenDrain(limit) == "" && drainGzipViolation(drainGzipPlantedNarrow, limit, 5, false) != nil {
			drainKills++
		}
		if knownOpenReadCapped(limit, math.MaxInt64-1, 0) == "" && readCappedViolation(readCappedPlantedNarrow, limit, math.MaxInt64-1, 0, 5) != nil {
			readKills++
		}
	}
	if drainKills == 0 || readKills == 0 {
		t.Fatalf("boundary seeds did not expose the planted narrowing: DrainGzip %d, readCapped %d", drainKills, readKills)
	}
	t.Logf("planted 32-bit cap narrowing: caught by %d DrainGzip and %d readCapped boundary seeds, by none of the %d old-harness caps",
		drainKills, readKills, len(oldHarnessCaps))
}

// TestArithCapOracleQuietOnProduction: every boundary seed outside the gate is
// accepted or refused exactly as the math/big reference says. (The fuzz
// targets run the same seeds; this keeps a failure visible by name.)
func TestArithCapOracleQuietOnProduction(t *testing.T) {
	for _, limit := range arithCapSeeds() {
		if knownOpenDrain(limit) == "" {
			for _, damage := range []bool{false, true} {
				if err := drainGzipViolation(DrainGzip, limit, 5, damage); err != nil {
					t.Error(err)
				}
			}
		}
		if knownOpenReadCapped(limit, math.MaxInt64-1, 0) == "" {
			if err := readCappedViolation(readCapped, limit, math.MaxInt64-1, 0, 5); err != nil {
				t.Error(err)
			}
		}
	}
}
