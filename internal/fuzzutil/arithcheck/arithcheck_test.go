package arithcheck

import (
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// recorder is a Reporter that keeps what was reported.
type recorder struct{ msgs []string }

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

// The planted functions are the defects the helper exists to catch: each
// narrows, multiplies or adds without a range check and wraps silently.

func plantedNarrowToUint16(n int) uint16   { return uint16(n) } // #nosec G115 -- planted defect
func plantedNarrowToInt32(n int64) int32   { return int32(n) }  // #nosec G115 -- planted defect
func plantedNarrowToUint32(n int64) uint32 { return uint32(n) } // #nosec G115 -- planted defect
func plantedMul32(a, b int32) int32        { return a * b }
func plantedAdd64(a, b int64) int64        { return a + b }
func plantedTTL(seconds int64) time.Duration {
	return time.Duration(seconds) * time.Second
}

func TestBoundariesContainTheRequiredValues(t *testing.T) {
	want := map[string]string{
		"0": "0", "-1": "-1",
		"MaxInt32-1": "2147483646", "MaxInt32": "2147483647", "MaxInt32+1": "2147483648",
		"MaxInt64-1": "9223372036854775806", "MaxInt64": "9223372036854775807", "MaxInt64+1": "9223372036854775808",
		"MaxUint32-1": "4294967294", "MaxUint32": "4294967295", "MaxUint32+1": "4294967296",
		"1<<31": "2147483648", "1<<32": "4294967296",
	}
	have := map[string]string{}
	for _, b := range Boundaries() {
		have[b.Name] = b.Value.String()
	}
	for name, val := range want {
		// Names can differ for equal values (MaxInt32+1 is also 1<<31), so
		// look the value up rather than the name.
		found := false
		for _, v := range have {
			if v == val {
				found = true
			}
		}
		if !found {
			t.Errorf("boundary %s (%s) missing from the table", name, val)
		}
	}
}

func TestBoundariesAreDistinctAndSorted(t *testing.T) {
	bs := Boundaries()
	for i := 1; i < len(bs); i++ {
		if bs[i-1].Value.Cmp(bs[i].Value) >= 0 {
			t.Fatalf("entry %d (%s) is not above entry %d (%s)", i, bs[i].Name, i-1, bs[i-1].Name)
		}
	}
	bs[0].Value.SetInt64(12345) // a caller's edit must not reach the table
	if Boundaries()[0].Value.Cmp(big.NewInt(12345)) == 0 {
		t.Fatal("Boundaries returned shared storage")
	}
}

func TestValuesFitTheirType(t *testing.T) {
	has := func(vs []int32, x int32) bool {
		return slices.Contains(vs, x)
	}
	i32 := Values[int32]()
	for _, x := range []int32{0, -1, math.MaxInt32, math.MaxInt32 - 1, math.MinInt32} {
		if !has(i32, x) {
			t.Errorf("Values[int32] lacks %d", x)
		}
	}
	if len(Values[int32]()) >= len(Values[int64]()) {
		t.Error("Values[int32] should be a strict subset of Values[int64]")
	}
	u64 := Values[uint64]()
	if u64[len(u64)-1] != math.MaxUint64 {
		t.Errorf("Values[uint64] top is %d, want MaxUint64", u64[len(u64)-1])
	}
	if u32 := Values[uint32](); u32[len(u32)-1] != math.MaxUint32 || u32[0] != 0 {
		t.Errorf("Values[uint32] spans %d..%d, want 0..MaxUint32", u32[0], u32[len(u32)-1])
	}
}

func TestFits(t *testing.T) {
	cases := []struct {
		v    string
		i32  bool
		u32  bool
		i64  bool
		u64  bool
		int8 bool
	}{
		{"0", true, true, true, true, true},
		{"-1", true, false, true, false, true},
		{"127", true, true, true, true, true},
		{"128", true, true, true, true, false},
		{"2147483647", true, true, true, true, false},
		{"2147483648", false, true, true, true, false},
		{"4294967295", false, true, true, true, false},
		{"4294967296", false, false, true, true, false},
		{"9223372036854775807", false, false, true, true, false},
		{"9223372036854775808", false, false, false, true, false},
		{"18446744073709551615", false, false, false, true, false},
		{"18446744073709551616", false, false, false, false, false},
		{"-9223372036854775808", false, false, true, false, false},
		{"-9223372036854775809", false, false, false, false, false},
	}
	for _, c := range cases {
		v, _ := new(big.Int).SetString(c.v, 10)
		for name, got := range map[string]bool{
			"int32": Fits[int32](v), "uint32": Fits[uint32](v), "int64": Fits[int64](v),
			"uint64": Fits[uint64](v), "int8": Fits[int8](v),
		} {
			want := map[string]bool{"int32": c.i32, "uint32": c.u32, "int64": c.i64, "uint64": c.u64, "int8": c.int8}[name]
			if got != want {
				t.Errorf("Fits[%s](%s) = %v, want %v", name, c.v, got, want)
			}
		}
	}
}

// TestNarrowCheckCatchesPlantedNarrowing runs every boundary value through
// the unchecked conversions: the helper must flag exactly the values that do
// not survive the conversion, and none that do.
func TestNarrowCheckCatchesPlantedNarrowing(t *testing.T) {
	caught := map[string]int{}
	for _, v := range Values[int]() {
		err := NarrowViolation("planted int->uint16", v, plantedNarrowToUint16(v))
		inRange := v >= 0 && v <= math.MaxUint16
		if inRange && err != nil {
			t.Errorf("int->uint16 of %d is exact but was reported: %v", v, err)
		}
		if !inRange && err == nil {
			t.Errorf("int->uint16 of %d wraps but was not reported", v)
		}
		if err != nil {
			caught["uint16"]++
		}
	}
	for _, v := range Values[int64]() {
		err := NarrowViolation("planted int64->int32", v, plantedNarrowToInt32(v))
		inRange := v >= math.MinInt32 && v <= math.MaxInt32
		if inRange != (err == nil) {
			t.Errorf("int64->int32 of %d: in range %v, violation %v", v, inRange, err)
		}
		if err != nil {
			caught["int32"]++
		}
		err = NarrowViolation("planted int64->uint32", v, plantedNarrowToUint32(v))
		inRange = v >= 0 && v <= math.MaxUint32
		if inRange != (err == nil) {
			t.Errorf("int64->uint32 of %d: in range %v, violation %v", v, inRange, err)
		}
		if err != nil {
			caught["uint32"]++
		}
	}
	for _, k := range []string{"uint16", "int32", "uint32"} {
		if caught[k] == 0 {
			t.Errorf("the planted %s narrowing was never caught: the table has no boundary that exposes it", k)
		}
	}
}

func TestMulAndAddCheckCatchPlantedWrap(t *testing.T) {
	var mulCaught, addCaught, ttlCaught int
	vals := Values[int32]()
	for _, a := range vals {
		for _, b := range vals {
			err := MulViolation("planted mul32", a, b, plantedMul32(a, b))
			if fits := MulFits(a, b); fits != (err == nil) {
				t.Fatalf("mul32 %d*%d: fits %v, violation %v", a, b, fits, err)
			}
			if err != nil {
				mulCaught++
			}
		}
	}
	for _, a := range Values[int64]() {
		for _, b := range Values[int64]() {
			err := AddViolation("planted add64", a, b, plantedAdd64(a, b))
			if fits := AddFits(a, b); fits != (err == nil) {
				t.Fatalf("add64 %d+%d: fits %v, violation %v", a, b, fits, err)
			}
			if err != nil {
				addCaught++
			}
		}
	}
	for _, s := range Values[int64]() {
		if MulViolation("planted ttl", time.Duration(s), time.Second, plantedTTL(s)) != nil {
			ttlCaught++
		}
	}
	if mulCaught == 0 || addCaught == 0 || ttlCaught == 0 {
		t.Fatalf("planted wraps not caught: mul %d add %d ttl %d", mulCaught, addCaught, ttlCaught)
	}
	// The smallest second count whose Duration wraps is 9223372037 (2^63/1e9
	// rounded up); neighbours must be classified correctly.
	if MulViolation("ttl", time.Duration(9223372036), time.Second, plantedTTL(9223372036)) != nil {
		t.Error("9223372036 s fits in a Duration but was reported")
	}
	if MulViolation("ttl", time.Duration(9223372037), time.Second, plantedTTL(9223372037)) == nil {
		t.Error("9223372037 s wraps a Duration but was not reported")
	}
}

func TestChecksPassOnCorrectArithmetic(t *testing.T) {
	r := &recorder{}
	for _, a := range Values[int64]() {
		for _, b := range Values[int64]() {
			if MulFits(a, b) {
				MulCheck(r, "mul", a, b, a*b)
			}
			if AddFits(a, b) {
				AddCheck(r, "add", a, b, a+b)
			}
		}
		if a >= 0 && a <= math.MaxUint32 {
			NarrowCheck(r, "narrow", a, uint32(a)) // #nosec G115 -- range checked on the line above
		}
	}
	if len(r.msgs) != 0 {
		t.Fatalf("correct arithmetic reported: %v", r.msgs[0])
	}
}

func TestChecksReportThroughTheReporter(t *testing.T) {
	r := &recorder{}
	if MulCheck(r, "size", int32(1<<20), int32(1<<12), plantedMul32(1<<20, 1<<12)) {
		t.Error("MulCheck passed a wrapped product")
	}
	if AddCheck(r, "offset", int64(math.MaxInt64), int64(1), plantedAdd64(math.MaxInt64, 1)) {
		t.Error("AddCheck passed a wrapped sum")
	}
	if NarrowCheck(r, "len", 65536, plantedNarrowToUint16(65536)) {
		t.Error("NarrowCheck passed a truncated length")
	}
	if len(r.msgs) != 3 {
		t.Fatalf("want 3 reports, got %d: %v", len(r.msgs), r.msgs)
	}
	for i, want := range []string{"size", "offset", "len"} {
		if !strings.Contains(r.msgs[i], want) || !strings.Contains(r.msgs[i], "arithmetic oracle") {
			t.Errorf("report %d lacks %q: %s", i, want, r.msgs[i])
		}
	}
}
