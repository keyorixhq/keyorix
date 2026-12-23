package archdiff

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestObserveCanonical(t *testing.T) {
	m1 := map[string]int{"a": 1, "b": 2, "c": 3, "d": 4}
	m2 := map[string]int{"d": 4, "c": 3, "b": 2, "a": 1}
	for range 20 {
		if Observe(m1) != Observe(m2) {
			t.Fatal("map order leaked into the digest")
		}
	}
	if Observe(int32(-5)) != Observe(int64(-5)) || Observe(uint8(7)) != Observe(uint64(7)) {
		t.Error("integer width leaked into the digest")
	}
	if Observe("ab", "c") == Observe("a", "bc") {
		t.Error("part boundaries are not length-prefixed")
	}
	if Observe(1) == Observe("1") || Observe(nil) == Observe(false) {
		t.Error("type tags do not separate kinds")
	}
	nan1 := math.Float64frombits(0x7ff8000000000001)
	nan2 := math.Float64frombits(0xfff8000000000000)
	o1, o2 := NewObserver(), NewObserver()
	o1.Float(nan1)
	o2.Float(nan2)
	if o1.Sum() != o2.Sum() {
		t.Error("NaN payload not masked by Float")
	}
	b1, b2 := NewObserver(), NewObserver()
	b1.FloatBits(nan1)
	b2.FloatBits(nan2)
	if b1.Sum() == b2.Sum() {
		t.Error("FloatBits must keep the NaN payload")
	}
}

func TestMaskErrText(t *testing.T) {
	if MaskErrText("unable to decode") != MaskErrText("cannot decode") {
		t.Error("json/v2 modal verb not masked")
	}
}

func TestParseCorpus(t *testing.T) {
	in := "go test fuzz v1\nstring(\"a\\nb\")\n[]byte(\"\\x00\\xff\")\nint(-3)\nuint32(7)\nfloat64(1.5)\nbool(true)\n"
	args, err := ParseCorpus([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := &Seed{Args: args}
	if len(s.Args) != 6 || s.Str(0) != "a\nb" || !bytes.Equal(s.Bytes(1), []byte{0, 0xff}) {
		t.Fatalf("unexpected parse: %+v", s.Args)
	}
	if _, err := ParseCorpus([]byte("not a corpus")); err == nil {
		t.Error("missing header accepted")
	}
}

func testLine(target, seed, digest, arch string) Line {
	return Line{Target: target, Seed: seed, Digest: digest, GoVersion: "go1.26", GOARCH: arch, Commit: "c0ffee", GOOS: "linux"}
}

func TestRecordRoundTrip(t *testing.T) {
	dir := t.TempDir()
	seed := strings.Repeat("ab", 32)
	l := testLine("x.y", seed, strings.Repeat("cd", 32), "amd64")
	if err := WriteLine(dir, l); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.y", seed+".digest")); err != nil {
		t.Fatal(err)
	}
	d, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := d["x.y"][seed]; got != l {
		t.Fatalf("round trip: %+v != %+v", got, l)
	}
	if _, err := ParseLine("x.y\tshort\tshort"); err == nil {
		t.Error("malformed line accepted")
	}
}

func hex64(c string) string { return strings.Repeat(c, 64) }

func stat(r Result, target string) TargetStat {
	for _, t := range r.Targets {
		if t.Target == target {
			return t
		}
	}
	return TargetStat{Target: "absent"}
}

func TestCompareCounts(t *testing.T) {
	a := Digests{"t": {hex64("1"): testLine("t", hex64("1"), hex64("a"), "arm64"), hex64("2"): testLine("t", hex64("2"), hex64("a"), "arm64"), hex64("3"): testLine("t", hex64("3"), hex64("a"), "arm64")}}
	b := Digests{"t": {hex64("1"): testLine("t", hex64("1"), hex64("a"), "amd64"), hex64("2"): testLine("t", hex64("2"), hex64("b"), "amd64"), hex64("4"): testLine("t", hex64("4"), hex64("a"), "amd64")}}
	r := Compare(a, b)
	st := stat(r, "t")
	if st.Compared != 2 || st.Equal != 1 || st.Different != 1 || st.MissingB != 1 || st.MissingA != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if !r.Differences() {
		t.Error("Differences() false with a differing seed")
	}
	var out bytes.Buffer
	r.Print(&out)
	if !strings.Contains(out.String(), "DIFF\tt\t"+hex64("2")) {
		t.Errorf("difference not listed by target and seed:\n%s", out.String())
	}
}

// Red proof (ARCHDIFF-1): architecture-dependent behaviour planted in a probe must be caught
// by the digest + compare path. The two "machines" are emulated on one host by switching the
// facts the planted code branches on (pointer size, byte order), so the proof runs anywhere.
var (
	plantedPtrSize  = unsafe.Sizeof(uintptr(0))
	plantedHostRead = func(b []byte) uint32 { // reads a uint32 through unsafe, host byte order
		var p [4]byte
		copy(p[:], b)
		return *(*uint32)(unsafe.Pointer(&p[0]))
	}
)

func plantedProbes(ptrSize uintptr, read func([]byte) uint32) []Probe {
	return []Probe{
		{Target: "planted.sizeof", Run: func(s *Seed, o *Observer) {
			// a platform-dependent size leaking into the output (unsafe.Sizeof of a word)
			o.Uint(uint64(ptrSize) * uint64(len(s.Bytes(0))+1))
		}},
		{Target: "planted.unsafe-read", Run: func(s *Seed, o *Observer) { o.Uint(uint64(read(s.Bytes(0)))) }},
		{Target: "planted.clean", Run: func(s *Seed, o *Observer) { o.Uint(uint64(binary.BigEndian.Uint32(append(s.Bytes(0), 0, 0, 0, 0)))) }},
	}
}

func runPlanted(t *testing.T, ptrSize uintptr, read func([]byte) uint32, arch string) Digests {
	t.Helper()
	dir := t.TempDir()
	ctx := Context{GoVersion: "go1.26", GOOS: "linux", GOARCH: arch, Commit: "c0ffee"}
	if _, err := Digest(plantedProbes(ptrSize, read), t.TempDir(), dir, ctx, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	d, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRedProofPlantedArchDependence(t *testing.T) {
	big := func(b []byte) uint32 { var p [4]byte; copy(p[:], b); return binary.BigEndian.Uint32(p[:]) }
	little := func(b []byte) uint32 { var p [4]byte; copy(p[:], b); return binary.LittleEndian.Uint32(p[:]) }

	// sanity: on this host the unsafe read is the native order, so the planted read is real
	if native := plantedHostRead([]byte{1, 2, 3, 4}); native != little([]byte{1, 2, 3, 4}) && native != big([]byte{1, 2, 3, 4}) {
		t.Fatal("unsafe read is neither byte order")
	}
	_ = plantedPtrSize

	// green: two machines that behave the same compare equal
	same := Compare(runPlanted(t, 8, little, "amd64"), runPlanted(t, 8, little, "arm64"))
	if same.Differences() {
		t.Fatal("identical behaviour reported as different")
	}
	// red: pointer size and byte order differ, as between amd64 and a 32-bit big-endian host
	diff := Compare(runPlanted(t, 8, little, "amd64"), runPlanted(t, 4, big, "s390x"))
	if !diff.Differences() {
		t.Fatal("planted architecture-dependent behaviour not detected")
	}
	if stat(diff, "planted.unsafe-read").Different == 0 {
		t.Error("unsafe uint32 read not detected")
	}
	if stat(diff, "planted.sizeof").Different == 0 {
		t.Error("platform-dependent unsafe.Sizeof not detected")
	}
	if stat(diff, "planted.clean").Different != 0 {
		t.Error("an architecture-independent probe was reported as different")
	}
}
