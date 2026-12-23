package archdiff

import (
	"math"
	"testing"
)

// wrapInt64 must agree with the two's-complement reinterpretation the Go spec defines.
func TestWrapInt64(t *testing.T) {
	for _, c := range []struct {
		in   uint64
		want int64
	}{
		{0, 0},
		{1, 1},
		{math.MaxInt64, math.MaxInt64},
		{math.MaxInt64 + 1, math.MinInt64},
		{math.MaxInt64 + 2, math.MinInt64 + 1},
		{math.MaxUint64, -1},
		{math.MaxUint64 - 1, -2},
	} {
		if got := wrapInt64(c.in); got != c.want {
			t.Errorf("wrapInt64(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestObserverSumIs256Bits(t *testing.T) {
	a, b := NewObserver(), NewObserver()
	a.Str("x")
	b.Str("y")
	if len(a.Sum()) != 64 || !hexRE.MatchString(a.Sum()) {
		t.Fatalf("digest %q is not 64 hex digits", a.Sum())
	}
	if a.Sum() == b.Sum() {
		t.Fatal("different streams gave the same digest")
	}
	c := NewObserver()
	c.Str("x")
	if a.Sum() != c.Sum() {
		t.Fatal("same stream gave different digests")
	}
}
