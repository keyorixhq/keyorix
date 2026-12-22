package probes

import (
	"math"
	"testing"
)

// The shift and mask helpers must match what the real narrowing conversions do.
func TestTruncMatchesConversions(t *testing.T) {
	signed := []int64{0, 1, -1, 127, 128, math.MaxInt32, math.MaxInt32 + 1, math.MinInt32, math.MinInt32 - 1,
		math.MaxInt64, math.MinInt64, 0x1_2345_6789, -0x1_2345_6789}
	for _, v := range signed {
		if got, want := truncSigned(v, 32), int64(int32(v)); got != want { // #nosec G115 -- the conversion is the reference
			t.Errorf("truncSigned(%d, 32) = %d, want %d", v, got, want)
		}
		if got, want := truncSigned(v, 64), v; got != want {
			t.Errorf("truncSigned(%d, 64) = %d, want %d", v, got, want)
		}
	}
	unsigned := []uint64{0, 1, math.MaxUint32, math.MaxUint32 + 1, math.MaxUint64, 0x1_2345_6789}
	for _, v := range unsigned {
		if got, want := truncUnsigned(v, 32), uint64(uint32(v)); got != want { // #nosec G115 -- the conversion is the reference
			t.Errorf("truncUnsigned(%d, 32) = %d, want %d", v, got, want)
		}
		if got := truncUnsigned(v, 64); got != v {
			t.Errorf("truncUnsigned(%d, 64) = %d, want %d", v, got, v)
		}
	}
}
