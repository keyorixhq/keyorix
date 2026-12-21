package bundleverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
)

// Arithmetic oracle for the manifest size field (ARITH-1).
//
// A bundle manifest declares each component's size as an int64, and
// streamComponent reads at most size+1 bytes of the tar entry to compare the
// byte count with it. The oracle feeds an entry of a known length with its true
// digest and requires the component to be accepted exactly when the declared
// size equals that length, whatever the declared size is (zero, negative,
// 1<<32 more than the truth, MaxInt64, MinInt64). A size field whose
// size+1 wraps, or that is truncated on the way, must not turn a mismatch into
// an accept, nor a match into a refusal.
//
// It does not verify the digest comparison, the path handling or the
// extraction to disk (destDir is empty here); those have their own tests.

type sizeResolver func(tr io.Reader, comp Component, destDir string) error

func componentSizeViolation(stream sizeResolver, data []byte, declared int64) error {
	sum := sha256.Sum256(data)
	comp := Component{Path: "payload.bin", SHA256: hex.EncodeToString(sum[:]), Size: declared}
	err := stream(bytes.NewReader(data), comp, "")
	wantOK := arithcheck.Big(declared).Cmp(arithcheck.Big(int64(len(data)))) == 0
	switch {
	case wantOK && err != nil:
		return fmt.Errorf("declared size %d equals the entry length %d but was refused: %v", declared, len(data), err)
	case !wantOK && err == nil:
		return fmt.Errorf("declared size %d, entry length %d: accepted", declared, len(data))
	}
	return nil
}

func sizeSeeds(n int64) []int64 {
	seeds := arithcheck.Values[int64]()
	for _, d := range []int64{-1, 0, 1, 1 << 32, -(1 << 32)} {
		seeds = append(seeds, n+d)
	}
	return seeds
}

// FuzzComponentSizeArithmetic drives streamComponent with boundary size fields.
func FuzzComponentSizeArithmetic(f *testing.F) {
	for _, n := range []uint8{0, 1, 5} {
		for _, s := range sizeSeeds(int64(n)) {
			f.Add(s, n)
		}
	}
	f.Fuzz(func(t *testing.T, declared int64, n uint8) {
		data := bytes.Repeat([]byte{0xA5}, int(n))
		if err := componentSizeViolation(streamComponent, data, declared); err != nil {
			t.Fatal(err)
		}
	})
}

// plantedStreamComponent compares only the low 32 bits of the declared size,
// the defect the oracle is meant to find.
func plantedStreamComponent(tr io.Reader, comp Component, destDir string) error {
	comp.Size = int64(uint32(comp.Size)) // #nosec G115 -- planted defect
	return streamComponent(tr, comp, destDir)
}

// TestComponentSizeOracleKillsPlantedTruncation: sizes below 1<<32 (what a
// bundle with real payloads declares) cannot tell the planted variant from
// production; the boundary seeds can.
func TestComponentSizeOracleKillsPlantedTruncation(t *testing.T) {
	data := []byte("hello")
	for _, s := range []int64{0, 1, 4, 5, 6, 1 << 20, math.MaxInt32} {
		if err := componentSizeViolation(plantedStreamComponent, data, s); err != nil {
			t.Errorf("size %d: planted variant reported: %v", s, err)
		}
	}
	var kills int
	for _, s := range sizeSeeds(int64(len(data))) {
		if componentSizeViolation(plantedStreamComponent, data, s) != nil {
			kills++
		}
	}
	if kills == 0 {
		t.Fatal("no boundary size exposed the planted 32-bit truncation")
	}
}

func TestComponentSizeOracleQuietOnProduction(t *testing.T) {
	for _, n := range []int{0, 1, 5} {
		for _, s := range sizeSeeds(int64(n)) {
			if err := componentSizeViolation(streamComponent, bytes.Repeat([]byte{1}, n), s); err != nil {
				t.Error(err)
			}
		}
	}
}
