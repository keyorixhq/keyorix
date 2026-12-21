package arithcheck

import (
	"math"
	"math/big"
	"sort"
)

// Boundary is one named entry of the boundary-value table.
type Boundary struct {
	Name  string
	Value *big.Int
}

// anchors are the numbers around which a width change, a sign change or a
// multiplication first goes wrong. Each contributes anchor-1, anchor and
// anchor+1 to the table.
var anchors = []struct {
	name string
	v    *big.Int
}{
	{"1<<7", big.NewInt(1 << 7)},
	{"1<<8", big.NewInt(1 << 8)},
	{"1<<15", big.NewInt(1 << 15)},
	{"1<<16", big.NewInt(1 << 16)},
	{"MaxInt32", big.NewInt(math.MaxInt32)},
	{"1<<31", big.NewInt(1 << 31)},
	{"MaxUint32", big.NewInt(math.MaxUint32)},
	{"1<<32", big.NewInt(1 << 32)},
	{"MinInt32", big.NewInt(math.MinInt32)},
	{"MaxInt64", big.NewInt(math.MaxInt64)},
	{"MinInt64", big.NewInt(math.MinInt64)},
	{"MaxUint64", new(big.Int).SetUint64(math.MaxUint64)},
}

// Boundaries returns the table: 0, 1, -1, and for every anchor its value and
// both neighbours (so MaxInt32-1, MaxInt32, MaxInt32+1, 1<<31, MaxUint32+-1,
// 1<<32, MaxInt64+-1, ...). Entries are distinct by value and sorted
// ascending. The result is a fresh copy.
func Boundaries() []Boundary {
	seen := map[string]bool{}
	var out []Boundary
	add := func(name string, v *big.Int) {
		if seen[v.String()] {
			return
		}
		seen[v.String()] = true
		out = append(out, Boundary{Name: name, Value: v})
	}
	add("0", big.NewInt(0))
	add("1", big.NewInt(1))
	add("-1", big.NewInt(-1))
	one := big.NewInt(1)
	for _, a := range anchors {
		add(a.name, new(big.Int).Set(a.v))
		add(a.name+"-1", new(big.Int).Sub(a.v, one))
		add(a.name+"+1", new(big.Int).Add(a.v, one))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value.Cmp(out[j].Value) < 0 })
	return out
}

// Values returns the table entries that fit in T, ascending, as T values: the
// seeds for a harness whose parameter is a T.
func Values[T Integer]() []T {
	var out []T
	for _, b := range Boundaries() {
		if !Fits[T](b.Value) {
			continue
		}
		if b.Value.IsInt64() {
			out = append(out, T(b.Value.Int64()))
		} else {
			out = append(out, T(b.Value.Uint64()))
		}
	}
	return out
}
