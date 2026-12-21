package backupfmt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// Arithmetic oracle for the archive reader's size caps (ARITH-1).
//
// DrainGzip and readCapped bound a stream with io.LimitReader(r, limit+1): the
// extra byte is how they tell "exactly limit" from "more than limit". The
// limit comes from the --max-entry-bytes / --max-total-bytes flags, an int64,
// so limit+1 is arithmetic on a caller-chosen value. The oracle recomputes the
// accept/refuse decision for a stream of a known length with math/big, where
// nothing wraps, and compares it with the function's answer:
//
//   - DrainGzip(limit) on an n-byte stream must refuse when n > limit and must
//     refuse a damaged gzip trailer whenever it was readable within the limit;
//     it must accept the rest;
//   - readCapped(limit, maxTotal, totalRead) on an n-byte entry must return the
//     whole entry when n <= min(max(maxTotal-totalRead, 0), limit), advance
//     totalRead by exactly n, and refuse every other entry.
//
// It does not verify the tar or gzip parsers, the manifest rules in
// ExtractArchive, or the CLI flag parsing: the caps are driven directly.

// arithCapSeeds are the limits where limit+1, maxTotal-totalRead or a 32-bit
// narrowing first misbehaves.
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

func tarEntryOf(n int) *tar.Reader {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "e", Mode: 0o600, Size: int64(n), Typeflag: tar.TypeReg}); err != nil {
		panic(err)
	}
	if _, err := tw.Write(bytes.Repeat([]byte{0x5A}, n)); err != nil {
		panic(err)
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	tr := tar.NewReader(&buf)
	if _, err := tr.Next(); err != nil {
		panic(err)
	}
	return tr
}

// readCappedViolation is the readCapped oracle. totalRead0 is the running
// total before the call (a counter, so never negative).
func readCappedViolation(read func(*tar.Reader, int64, int64, *int64, string) ([]byte, error), limit, maxTotal, totalRead0 int64, n int) error {
	tr := tarEntryOf(n)
	total := totalRead0

	rem := new(big.Int).Sub(arithcheck.Big(maxTotal), arithcheck.Big(totalRead0))
	if rem.Sign() < 0 {
		rem.SetInt64(0)
	}
	eff := arithcheck.Big(limit)
	if rem.Cmp(eff) < 0 {
		eff = rem
	}
	wantOK := big.NewInt(int64(n)).Cmp(eff) <= 0

	data, err := read(tr, limit, maxTotal, &total, "e")
	switch {
	case wantOK && err != nil:
		return capViolationf("limit %d maxTotal %d totalRead %d, entry of %d bytes fits the cap %s but was refused: %v",
			limit, maxTotal, totalRead0, n, eff, err)
	case !wantOK && err == nil:
		return capViolationf("limit %d maxTotal %d totalRead %d, entry of %d bytes exceeds the cap %s but was returned (%d bytes, limit+1 fits: %v)",
			limit, maxTotal, totalRead0, n, eff, len(data), arithcheck.AddFits(limit, 1))
	case wantOK:
		if len(data) != n {
			return capViolationf("limit %d maxTotal %d, entry of %d bytes returned as %d bytes", limit, maxTotal, n, len(data))
		}
		if v := arithcheck.AddViolation("totalRead", totalRead0, int64(n), total); v != nil {
			return v
		}
	case !wantOK && total != totalRead0:
		return capViolationf("a refused entry advanced totalRead from %d to %d", totalRead0, total)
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
		if reason := knownOpenDrain(limit); reason != "" {
			t.Skip(reason)
		}
		if err := drainGzipViolation(DrainGzip, limit, int(n%4096), damage); err != nil {
			t.Fatal(err)
		}
	})
}

// FuzzReadCappedArithmetic drives readCapped's maxTotal-totalRead and
// effLimit+1 with boundary caps.
func FuzzReadCappedArithmetic(f *testing.F) {
	totals := []int64{math.MaxInt64, math.MaxInt64 - 1, 1 << 32, 5, 0, math.MinInt64}
	for _, limit := range arithCapSeeds() {
		for _, maxTotal := range totals {
			f.Add(limit, maxTotal, int64(0), uint16(5))
		}
		f.Add(limit, int64(math.MaxInt64), int64(3), uint16(0))
		// maxTotal-totalRead with a very negative maxTotal and a non-zero count.
		f.Add(limit, int64(math.MinInt64), int64(1), uint16(5))
		f.Add(limit, int64(math.MinInt64+1), int64(2), uint16(0))
	}
	f.Fuzz(func(t *testing.T, limit, maxTotal, totalRead0 int64, n uint16) {
		if totalRead0 < 0 { // a running byte count is never negative
			t.Skip("totalRead is a running byte count, never negative")
		}
		if reason := knownOpenReadCapped(limit, maxTotal, totalRead0); reason != "" {
			t.Skip(reason)
		}
		if err := readCappedViolation(readCapped, limit, maxTotal, totalRead0, int(n%4096)); err != nil {
			t.Fatal(err)
		}
	})
}
