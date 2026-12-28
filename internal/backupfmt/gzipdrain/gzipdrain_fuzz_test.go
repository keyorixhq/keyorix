package gzipdrain

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/big"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// Arithmetic oracle for DrainGzip's size cap (ARITH-1), moved here with the function
// from internal/backupfmt (arith_cap_fuzz_test.go).
//
// DrainGzip bounds a stream with io.LimitReader(r, limit+1): the extra byte is how it
// tells "exactly limit" from "more than limit". The limit comes from the
// --max-entry-bytes / --max-total-bytes flags, an int64, so limit+1 is arithmetic on a
// caller-chosen value. The oracle recomputes the accept/refuse decision for a stream of
// a known length with math/big, where nothing wraps: DrainGzip(limit) on an n-byte
// stream must refuse when n > limit and must refuse a damaged gzip trailer whenever it
// was readable within the limit; it must accept the rest.
//
// It does not verify the gzip parser, readCapped (it stays in internal/backupfmt with
// its own oracle), or the CLI flag parsing: the cap is driven directly.

// arithCapSeeds are the limits where limit+1 or a 32-bit narrowing first misbehaves.
func arithCapSeeds() []int64 { return arithcheck.Values[int64]() }

// gzipOf returns a gzip stream of n bytes; with damage set the CRC in the
// trailer is wrong.
func gzipOf(n int, damage bool) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(bytes.Repeat([]byte{0xA5}, n)); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	b := buf.Bytes()
	if damage {
		b[len(b)-8] ^= 0xFF // first byte of the CRC-32 trailer
	}
	return b
}

// drainGzipViolation is the DrainGzip oracle; the function under test is a
// parameter so a unit test can run it against a planted wrapping variant.
func drainGzipViolation(drain func(*gzip.Reader, int64) error, limit int64, n int, damage bool) error {
	zr, err := gzip.NewReader(bytes.NewReader(gzipOf(n, damage)))
	if err != nil {
		return err
	}
	over := big.NewInt(int64(n)).Cmp(arithcheck.Big(limit)) > 0
	// A stream longer than the limit is refused for its size, a damaged one
	// for its checksum; either is a refusal.
	wantRefuse := over || damage
	err = drain(zr, limit)
	if wantRefuse && err == nil {
		return capViolationf("limit %d, stream of %d bytes, damaged=%v: accepted (limit+1 fits in int64: %v)",
			limit, n, damage, arithcheck.AddFits(limit, 1))
	}
	if !wantRefuse && err != nil {
		return capViolationf("limit %d, stream of %d bytes: refused a clean stream within the limit: %v", limit, n, err)
	}
	return nil
}

type capViolation string

func (e capViolation) Error() string { return string(e) }

func capViolationf(format string, args ...any) error {
	return capViolation(fmt.Sprintf(format, args...))
}

// FuzzDrainGzipLimitArithmetic drives DrainGzip's limit+1 with boundary limits.
func FuzzDrainGzipLimitArithmetic(f *testing.F) {
	for _, limit := range arithCapSeeds() {
		for _, n := range []uint16{0, 5} {
			f.Add(limit, n, false)
			f.Add(limit, n, true)
		}
	}
	f.Fuzz(func(t *testing.T, limit int64, n uint16, damage bool) {
		if err := drainGzipViolation(DrainGzip, limit, int(n%4096), damage); err != nil {
			t.Fatal(err)
		}
	})
}

// Red proof for the oracle: the planted variant narrows the cap to 32 bits before use,
// the defect the oracle is meant to find. It only differs from production for caps
// >= 1<<32.

func drainGzipPlantedNarrow(gz *gzip.Reader, limit int64) error {
	return DrainGzip(gz, int64(uint32(limit))) // #nosec G115 -- planted defect
}

// oldHarnessCaps are the caps the pre-existing archive harnesses pass to
// ExtractArchive (reader_fuzz_test.go, resguard_pilot_fuzz_test.go,
// i6_oldarchive_fuzz_test.go, extract_integrity_fuzz_test.go): all below 1<<32.
var oldHarnessCaps = []int64{1 << 12, 1 << 14, 64 << 10, 1 << 20, 1 << 23, 1 << 24}

// TestArithCapOracleKillsPlantedNarrowing is the red proof: with the cap narrowed to 32
// bits, the caps the old harnesses use never show it, and the boundary seeds do.
func TestArithCapOracleKillsPlantedNarrowing(t *testing.T) {
	for _, limit := range oldHarnessCaps {
		for _, n := range []int{0, 5} {
			if err := drainGzipViolation(drainGzipPlantedNarrow, limit, n, true); err != nil {
				t.Errorf("old-harness cap %d: planted DrainGzip already reported: %v", limit, err)
			}
		}
	}
	var drainKills int
	for _, limit := range arithCapSeeds() {
		if drainGzipViolation(drainGzipPlantedNarrow, limit, 5, false) != nil {
			drainKills++
		}
	}
	if drainKills == 0 {
		t.Fatalf("boundary seeds did not expose the planted narrowing in DrainGzip")
	}
	t.Logf("planted 32-bit cap narrowing: caught by %d DrainGzip boundary seeds, by none of the %d old-harness caps",
		drainKills, len(oldHarnessCaps))
}

// TestArithCapOracleQuietOnProduction: every boundary seed is accepted or refused
// exactly as the math/big reference says, MaxInt64 included. (The fuzz target runs the
// same seeds; this keeps a failure visible by name.)
func TestArithCapOracleQuietOnProduction(t *testing.T) {
	for _, limit := range arithCapSeeds() {
		for _, damage := range []bool{false, true} {
			if err := drainGzipViolation(DrainGzip, limit, 5, damage); err != nil {
				t.Error(err)
			}
		}
	}
}
