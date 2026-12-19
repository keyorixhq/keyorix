package libconformance

// Shared harness of the PKCS7 COST oracles (PKCS7COST1). Each *_pkcs7_cost_fuzz_test.go file
// holds one fuzz target for one digitorus/pkcs7 operation that had a crash/logic oracle but no
// cost oracle: PKCS7.VerifyWithOpts, PKCS7.Decrypt, PKCS7.DecryptUsingPSK, Encrypt,
// EncryptUsingPSK and SignedData.Finish. Parse alone already had bounded-work targets
// (FuzzDigitorusPKCS7BoundedWork, FuzzDERPKCS7BoundedWork); DegenerateCertificate is a
// separate target and is not touched here.
//
// # Two oracles per target, because they answer different questions
//
//  1. SHAPE (boundedwork): the operation is run on scaled variants of the fuzz input (content
//     repeated x1,x2,x4,x8, and the number of extra certificates / signed attributes /
//     recipients multiplied the same way). Time (process CPU) or allocation growing by more
//     than 3x per input doubling fails. This is the quadratic detector.
//  2. VECTOR (resguard): one input, one Probe.Measure, the Cost vector judged against a
//     budget calibrated from a measured run of the UNCHANGED library
//     (testdata/resguard-pkcs7-*-cost.json). alloc_bytes and mallocs are judged against the
//     calibrated absolute ceiling (4x the p99 of the calibration corpus, which contains the
//     largest input the fuzz body admits). Classes the library must not touch at all
//     (a file under the watched TempDir, a dial, bytes on the network, a goroutine that
//     outlives the call) have NO budget entry because calibration measured zero; the
//     rule in pkcs7CostJudge is "a meter the calibration never saw fire must stay zero".
//     That rule is derived from the budget file, not a hand-picked threshold.
//
// # Why the per-byte slope is not used for alloc_bytes
//
// Budget.Check's default slope is factor*(floor + perByte*N) with perByte = p99(cost/N) over the
// corpus. A corpus that contains a 20-byte input (cost/N in the thousands) makes the slope
// ceiling at 64 KiB roughly 100x the real cost, so a 64x allocation plant did not fire. These
// targets therefore switch alloc_bytes and mallocs to ModeAbsolute (Budget.UseAbsolute): the
// ceiling is 4x the largest calibrated cost. The price is stated in each target's header: an
// amplification on an input much smaller than the largest calibrated one is below the ceiling
// and is left to the shape oracle.
//
// # What none of this verifies
//
// Results are never compared (correct plaintext, valid signature, ...): the existing
// logic/differential oracles do that. Hangs are not judged either (no fuzzutil.Guard inside the
// measured window, see pkcs7CostEnv.measure). CPU time is judged only through the shape arm (the
// budget's cpu/wall meters are advisory in resguard). Only the first TWO dimensions the fuzz
// input carries are scaled (content, count); a cost that depends on the CONTENT of the bytes
// (a pathological ASN.1 shape) is the Parse targets' job, because these inputs are built by the
// library's own producers and are well-formed. Network and disk are metered only through the
// seams: a dial through a net.Dialer that bypasses NetMeter, or a file outside the watched
// TempDir, is invisible.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/boundedwork"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

const (
	// pkcs7CostMaxContent bounds the fuzz-supplied content. It is also the largest content the
	// calibration corpus contains, so the absolute ceiling covers every input the body admits.
	pkcs7CostMaxContent = 64 << 10
	// pkcs7CostMaxCount bounds the certificate / attribute / recipient unit a fuzz input can ask
	// for; the scaled variants multiply it by up to 8.
	pkcs7CostMaxCount = 32
)

// pkcs7CostSpec is the scalable description of one input: content bytes plus two counts whose
// meaning is per target (extra certificates, signed attributes, recipients).
type pkcs7CostSpec struct {
	content      []byte
	certs, attrs int
}

// pkcs7CostCountWeight is the nominal number of padding bytes encode appends per certificate,
// attribute or recipient. boundedwork fits cost against len(input), so a producer op whose
// []byte input is an encoded spec would otherwise show a constant length while the count (and the
// cost) grows, and the fit would be degenerate (measured: every doubling read 1.00x on a planted
// quadratic). The padding is ignored by decode; it only makes len(input) track the scaling.
const pkcs7CostCountWeight = 256

// encode puts the spec in one []byte (u16 certs, u16 attrs, u32 content length, content, padding
// of pkcs7CostCountWeight bytes per count), because boundedwork scales and passes a single []byte.
func (s pkcs7CostSpec) encode() []byte {
	b := make([]byte, 8, 8+len(s.content)+pkcs7CostCountWeight*(s.certs+s.attrs))
	binary.BigEndian.PutUint16(b[0:], uint16(s.certs))
	binary.BigEndian.PutUint16(b[2:], uint16(s.attrs))
	binary.BigEndian.PutUint32(b[4:], uint32(len(s.content)))
	b = append(b, s.content...)
	return append(b, make([]byte, pkcs7CostCountWeight*(s.certs+s.attrs))...)
}

func decodePKCS7CostSpec(b []byte) pkcs7CostSpec {
	if len(b) < 8 {
		return pkcs7CostSpec{}
	}
	n := min(int(binary.BigEndian.Uint32(b[4:])), len(b)-8)
	return pkcs7CostSpec{
		certs:   int(binary.BigEndian.Uint16(b[0:])),
		attrs:   int(binary.BigEndian.Uint16(b[2:])),
		content: b[8 : 8+n],
	}
}

// clampPKCS7CostSpec applies the fuzz-body limits: content at most pkcs7CostMaxContent, counts
// at most maxCount.
func clampPKCS7CostSpec(content []byte, certs, attrs uint8, maxCount int) pkcs7CostSpec {
	if len(content) > pkcs7CostMaxContent {
		content = content[:pkcs7CostMaxContent]
	}
	return pkcs7CostSpec{content: content, certs: min(int(certs), maxCount), attrs: min(int(attrs), maxCount)}
}

// pkcs7CostOp describes one operation under test.
type pkcs7CostOp struct {
	// name is the target name (also the budget's Target).
	name string
	// budgetPath is the committed calibrated budget.
	budgetPath string
	// minUnit is the content size the scaler repeats the fuzz content up to, so factor 1 is
	// already in the regime where cost is measurable. Chosen in the target file from a measured
	// run (see its header).
	minUnit int
	// maxCount bounds the count dimensions of this op.
	maxCount int
	// prepare turns a spec into the []byte that run consumes: the artifact (token, envelope) for
	// a consumer op, the encoded spec for a producer op. Building it is NOT measured.
	prepare func(tb testing.TB, s pkcs7CostSpec) []byte
	// countDiv is the divisor of the count-dimension quadratic plant (0 = 8): small where a
	// large constant cost (the RSA private-key operation of Decrypt) would otherwise dilute it.
	countDiv int
	// timeDiv is the divisor of the content-dimension quadratic plant (0 = minUnit/512): smaller
	// where the constant RSA private-key cost would dilute the plant's first doublings. Set it on every
	// op: at the default the factor-1 plant is too short to rise above CPU-time noise, and the
	// fitted growth lands near the 3x threshold, so the positive control flakes under load.
	timeDiv int
	// run is the operation under test, called on prepare's output. It must not retain anything.
	run func(artifact []byte)
}

// scaled returns a spec grown by factor: content repeated up to minUnit then factor times, the
// counts multiplied by factor.
func (op pkcs7CostOp) scaled(s pkcs7CostSpec, factor int) pkcs7CostSpec {
	content := s.content
	if len(content) == 0 {
		content = []byte{0}
	}
	return pkcs7CostSpec{
		content: boundedwork.ScaleRepeat(op.minUnit)(content, factor),
		certs:   s.certs * factor,
		attrs:   s.attrs * factor,
	}
}

// scaledCounts grows ONLY the counts (certificates, attributes, recipients) by factor and keeps
// the content as it is: the count dimension in isolation, so a cost that is super-linear in the
// number of certificates is not hidden under a linear content cost.
func (op pkcs7CostOp) scaledCounts(s pkcs7CostSpec, factor int) pkcs7CostSpec {
	content := s.content
	if len(content) == 0 {
		content = []byte{0}
	}
	return pkcs7CostSpec{content: content, certs: s.certs * factor, attrs: s.attrs * factor}
}

// pkcs7CostConfig is the boundedwork configuration of every PKCS7 cost target: the same 3x
// per-doubling threshold and default floors as the yaml calibration (calibCfg) and the sizes
// 1,2,4,8. Three repeats keep a fuzz iteration cheap.
func pkcs7CostConfig() boundedwork.Config {
	return boundedwork.Config{
		Factors:     []int{1, 2, 4, 8},
		Repeats:     3,
		MaxInputLen: 8 << 20,
		MaxDoubling: 3.0,
	}
}

// growth runs the shape oracle for op on s, with `call` as the operation (the real op.run, or a
// planted wrapper in a positive control).
func (op pkcs7CostOp) growth(tb testing.TB, s pkcs7CostSpec, call func([]byte)) boundedwork.Verdict {
	tb.Helper()
	return op.growthWith(tb, s, op.scaled, call)
}

// growthWith is growth with an explicit scaler (op.scaled: every dimension; op.scaledCounts:
// the counts alone).
func (op pkcs7CostOp) growthWith(tb testing.TB, s pkcs7CostSpec, sc func(pkcs7CostSpec, int) pkcs7CostSpec, call func([]byte)) boundedwork.Verdict {
	tb.Helper()
	scale := func(base []byte, factor int) []byte {
		return op.prepare(tb, sc(decodePKCS7CostSpec(base), factor))
	}
	return boundedwork.Analyze(op.name, s.encode(), scale, call, pkcs7CostConfig())
}

// pkcs7CostEnv is the metering environment of one target: a Probe with a NetMeter and a watched
// TempDir.
type pkcs7CostEnv struct {
	probe *resguard.Probe
	net   *resguard.NetMeter
	dir   string
}

func newPKCS7CostEnv(tb testing.TB) *pkcs7CostEnv {
	tb.Helper()
	nm := resguard.NewNetMeter()
	dir := tb.TempDir()
	// SampleEvery 1: every input is exactly measured. The fuzz body is dominated by the
	// shape oracle's scaled runs, so the extra ReadMemStats/GC per input is not the cost driver.
	p := resguard.New(tb, resguard.Options{TempDir: dir, Net: nm, SampleEvery: 1})
	return &pkcs7CostEnv{probe: p, net: nm, dir: dir}
}

// pkcs7CostLabelKey is the pprof label measure puts on the measured call; pkcs7CostMeasureSeq
// makes its value unique per call.
const pkcs7CostLabelKey = "pkcs7cost-measure"

var pkcs7CostMeasureSeq atomic.Uint64

// measure runs call(artifact) under the probe and returns the Cost plus the goroutines the call
// started that are still alive after it settled (a leak).
//
// The call runs under a unique pprof label, which every goroutine it starts (transitively)
// inherits, and only goroutines carrying that label are counted. A process-wide
// runtime.NumGoroutine delta is not used: an unrelated goroutine that exits during the window
// (another test's leftovers settling across the GCs Probe.Measure forces) cancelled the planted
// leak to 0 in the merge queue, and one that starts during the window would be charged to a
// quiet call. Labelled goroutines are polled for up to 200 ms so one that is just finishing is
// not charged; a goroutine that never exits (the planted leak) is charged whatever the timing.
func (e *pkcs7CostEnv) measure(artifact []byte, call func([]byte)) (resguard.Cost, int) {
	id := strconv.FormatUint(pkcs7CostMeasureSeq.Add(1), 10)
	var c resguard.Cost
	// No fuzzutil.Guard around call: Guard's pooled runner goroutine is created and dropped by
	// the pool across the GCs Probe.Measure forces, which showed up as a 1-goroutine "leak" on
	// the unchanged library. Hangs are judged by the crash/hang targets (FuzzPKCS7VerifyWithOpts
	// and siblings) and by the fuzz engine's own per-input timeout, not here.
	pprof.Do(context.Background(), pprof.Labels(pkcs7CostLabelKey, id), func(context.Context) {
		c = e.probe.Measure(len(artifact), func() { call(artifact) })
	})
	leaked := 0
	for range 200 {
		if leaked = countLabelledGoroutines(pkcs7CostLabelKey, id); leaked == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return c, leaked
}

// countLabelledGoroutines counts the live goroutines whose pprof labels contain key=value, from
// the text goroutine profile (debug=1: "N @ pc..." record headers, each followed by a
// "# labels: {...}" line when the record's goroutines carry labels). If that format ever
// changes the count is 0, which turns the goroutine-leak positive control red.
func countLabelledGoroutines(key, value string) int {
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&buf, 1); err != nil {
		return 0
	}
	want := fmt.Sprintf("%q:%q", key, value)
	n, records := 0, 0
	for line := range strings.Lines(buf.String()) {
		if head, _, ok := strings.Cut(line, " @ "); ok {
			if v, err := strconv.Atoi(head); err == nil {
				records = v
				continue
			}
		}
		if strings.HasPrefix(line, "# labels: ") && strings.Contains(line, want) {
			n += records
		}
	}
	return n
}

// pkcs7CostStrictMeters are the cost classes the library has no business touching. They are
// judged by pkcs7CostJudge with the rule "no budget entry (calibration saw zero) => must be 0".
var pkcs7CostStrictMeters = []struct {
	name string
	get  func(resguard.Cost) float64
}{
	{"disk_files", func(c resguard.Cost) float64 { return float64(max(c.DiskFiles, 0)) }},
	{"disk_bytes", func(c resguard.Cost) float64 { return float64(max(c.DiskBytes, 0)) }},
	{"dials", func(c resguard.Cost) float64 { return float64(c.Dials) }},
	{"net_bytes_in", func(c resguard.Cost) float64 { return float64(max(c.NetBytesIn, 0)) }},
	{"net_bytes_out", func(c resguard.Cost) float64 { return float64(max(c.NetBytesOut, 0)) }},
}

// pkcs7CostJudge applies the budget plus the strict-zero rule and returns the findings (empty =
// quiet). leaked is the settled goroutine delta from measure.
func pkcs7CostJudge(b resguard.Budget, c resguard.Cost, leaked int) []string {
	var out []string
	b.Check(func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }, c)
	for _, m := range pkcs7CostStrictMeters {
		if _, calibrated := b.Meters[m.name]; calibrated {
			continue // Budget.Check already judged it against a measured ceiling
		}
		if v := m.get(c); v > 0 {
			out = append(out, fmt.Sprintf("%s=%.0f but calibration measured zero (the library must not touch it)", m.name, v))
		}
	}
	if c.DiskDirs > 0 {
		out = append(out, fmt.Sprintf("disk_dirs=%d (a directory appeared under the watched TempDir)", c.DiskDirs))
	}
	if leaked > 0 {
		out = append(out, fmt.Sprintf("goroutines: %d still alive after the call returned (leak)", leaked))
	}
	return out
}

// loadPKCS7CostBudget loads op's committed budget. Alloc meters are switched to the absolute
// ceiling (see the file header); live_heap, wall, cpu and the rest are dropped (live_heap is a
// whole-process post-GC delta, wall/cpu are advisory in resguard and judged by the shape arm).
func loadPKCS7CostBudget(tb testing.TB, op pkcs7CostOp) resguard.Budget {
	tb.Helper()
	b, err := resguard.LoadBudget(op.budgetPath)
	if err != nil {
		tb.Fatalf("%s: committed budget missing or unreadable (%v); run TestCalibrate_%s with RESGUARD_CALIBRATE=1", op.budgetPath, err, op.name)
	}
	b.KeepOnly("alloc_bytes", "mallocs", "disk_files", "disk_bytes", "dials", "net_bytes_in", "net_bytes_out")
	b.UseAbsolute("alloc_bytes", "mallocs")
	return b
}

// pkcs7CostCorpus is the calibration corpus: the spread of specs the fuzz body can produce, from
// empty to the maximum content and counts.
func pkcs7CostCorpus(maxCount int) []pkcs7CostSpec {
	var out []pkcs7CostSpec
	for _, n := range []int{0, 16, 1 << 10, 16 << 10, pkcs7CostMaxContent} {
		content := make([]byte, n)
		for i := range content {
			content[i] = byte(i*131 + 7)
		}
		for _, k := range [][2]int{{0, 0}, {maxCount, 0}, {0, maxCount}, {maxCount, maxCount}} {
			out = append(out, pkcs7CostSpec{content: content, certs: k[0], attrs: k[1]})
		}
	}
	return out
}

// calibratePKCS7Cost measures op over the corpus (cold-then-warm: every spec once unmetered so
// package init and lazy tables are not charged to the first sample, matching how the fuzz
// body warms up) and returns the calibrated budget.
func calibratePKCS7Cost(tb testing.TB, op pkcs7CostOp) resguard.Budget {
	tb.Helper()
	env := newPKCS7CostEnv(tb)
	var costs []resguard.Cost
	for _, s := range pkcs7CostCorpus(op.maxCount) {
		art := op.prepare(tb, s)
		op.run(art) // unmetered warm-up
		for range 3 {
			c, _ := env.measure(art, op.run)
			costs = append(costs, c)
		}
	}
	return resguard.Calibrate(op.name, costs, resguard.DefaultFactor)
}

// runPKCS7CostCalibrate is the body of every TestCalibrate_<Name>: it always checks that the
// calibration produced an alloc budget, and writes the file when RESGUARD_CALIBRATE=1.
func runPKCS7CostCalibrate(t *testing.T, op pkcs7CostOp) {
	b := calibratePKCS7Cost(t, op)
	if _, ok := b.Meters["alloc_bytes"]; !ok {
		t.Fatalf("alloc_bytes was not calibrated: %s", b.Summary())
	}
	if os.Getenv("RESGUARD_CALIBRATE") == "1" {
		if err := b.WriteJSON(op.budgetPath); err != nil {
			t.Fatalf("write budget: %v", err)
		}
		t.Logf("wrote %s: %s", op.budgetPath, b.Summary())
	}
}

// pkcs7CostFuzzBody is the body of every fuzz target.
func pkcs7CostFuzzBody(t *testing.T, op pkcs7CostOp, env *pkcs7CostEnv, b resguard.Budget, s pkcs7CostSpec) {
	t.Helper()
	// SHAPE: scaled variants of the fuzz input.
	v := op.growth(t, s, op.run)
	if v.SuperLinear {
		t.Fatalf("BOUNDED-WORK: %s is super-linear — %s; measurements=%+v", op.name, v.Reason, v.Measurements)
	}
	// SHAPE, count dimension alone (content held fixed).
	if s.certs > 0 || s.attrs > 0 {
		v := op.growthWith(t, s, op.scaledCounts, op.run)
		if v.SuperLinear {
			t.Fatalf("BOUNDED-WORK: %s is super-linear in the certificate/attribute/recipient count — %s; measurements=%+v", op.name, v.Reason, v.Measurements)
		}
	}
	// VECTOR: the input itself, once.
	art := op.prepare(t, s)
	c, leaked := env.measure(art, op.run)
	resguard.FeedCoverage(c)
	if f := pkcs7CostJudge(b, c, leaked); len(f) > 0 {
		t.Fatalf("RESGUARD %s: input=%d bytes: %s", op.name, len(art), strings.Join(f, "; "))
	}
}

// addPKCS7CostSeeds adds the standard seed set to f: empty, content only, certificate/attribute
// dimension only, both.
func addPKCS7CostSeeds(f *testing.F, content []byte) {
	f.Add(content, uint8(0), uint8(0))
	f.Add([]byte{}, uint8(0), uint8(0))
	f.Add([]byte("c"), uint8(8), uint8(0))
	f.Add([]byte("c"), uint8(0), uint8(8))
	f.Add(content, uint8(4), uint8(4))
}

// ---- planted cost bugs (positive controls) ----

// pkcs7CostSink defeats dead-code elimination of the planted work.
var pkcs7CostSink uint64

// pkcs7CostPlant wraps the real op with one planted cost defect.
type pkcs7CostPlant struct {
	name string
	// shape is true when the plant is detected by the shape oracle (growth), false when by the
	// vector oracle (budget / strict rule).
	shape bool
	wrap  func(env *pkcs7CostEnv, op pkcs7CostOp) (call func([]byte), cleanup func())
}

// plantedQuadraticTime does O(len^2) CPU with no allocation: k = len(input)/(minUnit/512) touched k times, i.e. 512 at factor 1 and 4096 at factor 8 whatever the op.
func plantedQuadraticTime(_ *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	return quadraticTimePlant(op, cmp.Or(op.timeDiv, max(op.minUnit/512, 1))), func() {}
}

// quadraticTimePlant is the planted O(len^2) CPU loop; div sets how many input bytes one inner
// iteration stands for (a larger div is cheaper).
func quadraticTimePlant(op pkcs7CostOp, div int) func([]byte) {
	return func(in []byte) {
		op.run(in)
		k := len(in) / div
		var acc uint64
		for i := range k {
			for j := range k {
				acc += uint64(in[(i+j)%len(in)])
			}
		}
		pkcs7CostSink += acc
	}
}

// plantedQuadraticAlloc allocates (len/256)^2 * 64 bytes (4x per doubling), touching them.
func plantedQuadraticAlloc(_ *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	return func(in []byte) {
		op.run(in)
		k := len(in) / 256
		buf := make([]byte, k*k*64)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		pkcs7CostSink += uint64(len(buf))
	}, func() {}
}

// planted64xAlloc allocates 64 bytes per input byte (linear: invisible to the shape oracle).
func planted64xAlloc(_ *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	return func(in []byte) {
		op.run(in)
		buf := make([]byte, 64*len(in))
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		pkcs7CostSink += uint64(len(buf))
	}, func() {}
}

// plantedGoroutineLeak starts one goroutine that outlives the call.
func plantedGoroutineLeak(_ *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	stop := make(chan struct{})
	var once sync.Once
	return func(in []byte) {
			op.run(in)
			go func() { <-stop }()
		}, func() {
			once.Do(func() { close(stop) })
		}
}

// plantedExtraFile writes one file under the watched TempDir.
func plantedExtraFile(env *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	return func(in []byte) {
		op.run(in)
		_ = os.WriteFile(filepath.Join(env.dir, "planted.bin"), in[:min(len(in), 64)], 0o600)
	}, func() { _ = os.Remove(filepath.Join(env.dir, "planted.bin")) }
}

// plantedExtraDial dials a loopback port nobody listens on through the metered dialer.
func plantedExtraDial(env *pkcs7CostEnv, op pkcs7CostOp) (func([]byte), func()) {
	return func(in []byte) {
		op.run(in)
		if c, err := env.net.DialContext(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
			_ = c.Close()
		}
	}, func() {}
}

var pkcs7CostPlants = []pkcs7CostPlant{
	{"quadratic-time", true, plantedQuadraticTime},
	{"quadratic-alloc", true, plantedQuadraticAlloc},
	{"alloc-64x", false, planted64xAlloc},
	{"goroutine-leak", false, plantedGoroutineLeak},
	{"extra-file", false, plantedExtraFile},
	{"extra-dial", false, plantedExtraDial},
}

// controlSpec is the spec every positive control and quiet test uses: big enough that
// factor 1 is already the largest calibrated content, with the counts at the op's maximum.
func (op pkcs7CostOp) controlSpec() pkcs7CostSpec {
	content := make([]byte, pkcs7CostMaxContent)
	for i := range content {
		content[i] = byte(i*131 + 7)
	}
	return pkcs7CostSpec{content: content, certs: op.maxCount, attrs: op.maxCount}
}

// runPKCS7CostPositiveControls is the body of every TestPositiveControl_<Name>. For each plant
// it asserts the oracle that is meant to see it fires, and asserts the SAME oracle is quiet on
// the unplanted call (so a plant that fires is not just an oracle that always fires).
func runPKCS7CostPositiveControls(t *testing.T, op pkcs7CostOp) {
	t.Helper()
	b := loadPKCS7CostBudget(t, op)
	env := newPKCS7CostEnv(t)
	s := op.controlSpec()
	art := op.prepare(t, s)
	op.run(art) // warm up

	for _, pl := range pkcs7CostPlants {
		t.Run(pl.name, func(t *testing.T) {
			call, cleanup := pl.wrap(env, op)
			defer cleanup()
			if pl.shape {
				// shape oracle on the content dimension only (counts 0): the scaler repeats the
				// one-byte content up to minUnit, so every variant is in the measurable regime and
				// the quadratic plants stay cheap enough to run.
				v := op.growth(t, pkcs7CostSpec{content: []byte{0}}, call)
				t.Logf("plant %s: judged=%v super=%v time=%.2fx alloc=%.2fx (%s)", pl.name, v.Judged, v.SuperLinear, v.TimeDoubling, v.AllocDoubling, v.Reason)
				if !v.SuperLinear {
					t.Fatalf("RED: the shape oracle did not fire on the planted %s (%s)", pl.name, v.Reason)
				}
				return
			}
			c, leaked := env.measure(art, call)
			f := pkcs7CostJudge(b, c, leaked)
			t.Logf("plant %s: findings=%v", pl.name, f)
			if len(f) == 0 {
				t.Fatalf("RED: the vector oracle did not fire on the planted %s (alloc=%d)", pl.name, c.AllocBytes)
			}
		})
	}
}

// runPKCS7CostCountPositiveControl plants the quadratic-time defect and shows the count-only
// shape arm sees it with the content held at one byte: the token/envelope grows with the
// certificate count alone. Skipped for ops without a count dimension (maxCount 0).
func runPKCS7CostCountPositiveControl(t *testing.T, op pkcs7CostOp) {
	t.Helper()
	if op.maxCount == 0 {
		t.Skip("no count dimension") //nolint:revive // documented: this op scales content only
	}
	call := quadraticTimePlant(op, cmp.Or(op.countDiv, 8))
	s := pkcs7CostSpec{content: []byte{0}, certs: op.maxCount}
	v := op.growthWith(t, s, op.scaledCounts, call)
	t.Logf("count plant: judged=%v super=%v time=%.2fx alloc=%.2fx lens=%v (%s)", v.Judged, v.SuperLinear, v.TimeDoubling, v.AllocDoubling, lensOf(v), v.Reason)
	if !v.SuperLinear {
		t.Fatalf("RED: the count-only shape arm did not fire on a planted quadratic (%s)", v.Reason)
	}
	// and silent on the real op with the same spec
	if rv := op.growthWith(t, s, op.scaledCounts, op.run); rv.SuperLinear {
		t.Fatalf("count-only shape arm fired on the unchanged library: %s", rv.Reason)
	}
}

func lensOf(v boundedwork.Verdict) []int {
	var out []int
	for _, m := range v.Measurements {
		out = append(out, m.InputLen)
	}
	return out
}

// runPKCS7CostQuiet is the body of every TestRealLibraryQuiet_<Name>: the unchanged library at
// the largest and a middling spec is judged by both oracles and must stay silent.
func runPKCS7CostQuiet(t *testing.T, op pkcs7CostOp) {
	t.Helper()
	b := loadPKCS7CostBudget(t, op)
	env := newPKCS7CostEnv(t)
	for _, s := range []pkcs7CostSpec{
		op.controlSpec(),
		{content: []byte("quiet-control"), certs: op.maxCount / 2, attrs: op.maxCount / 2},
		{},
	} {
		art := op.prepare(t, s)
		op.run(art)
		v := op.growth(t, s, op.run)
		t.Logf("quiet content=%dB certs=%d attrs=%d: judged=%v time=%.2fx(%v) alloc=%.2fx(%v) %s",
			len(s.content), s.certs, s.attrs, v.Judged, v.TimeDoubling, v.TimeJudged, v.AllocDoubling, v.AllocJudged, v.Reason)
		if v.SuperLinear {
			t.Fatalf("shape oracle fired on the unchanged library: %s", v.Reason)
		}
		c, leaked := env.measure(art, op.run)
		if f := pkcs7CostJudge(b, c, leaked); len(f) > 0 {
			t.Fatalf("vector oracle fired on the unchanged library: %s", strings.Join(f, "; "))
		}
	}
}

// ---- fixtures ----

var (
	pkcs7CostCertMu    sync.Mutex
	pkcs7CostExtraKey  *ecdsa.PrivateKey
	pkcs7CostExtraCert []*x509.Certificate
)

// pkcs7CostExtraCerts returns n distinct self-signed ECDSA certificates (grown lazily, shared).
func pkcs7CostExtraCerts(tb testing.TB, n int) []*x509.Certificate {
	tb.Helper()
	pkcs7CostCertMu.Lock()
	defer pkcs7CostCertMu.Unlock()
	if pkcs7CostExtraKey == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			tb.Fatalf("extra cert key: %v", err)
		}
		pkcs7CostExtraKey = k
	}
	for len(pkcs7CostExtraCert) < n {
		i := len(pkcs7CostExtraCert)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(1000 + i)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("pkcs7 cost extra %d", i)},
			NotBefore:             time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pkcs7CostExtraKey.PublicKey, pkcs7CostExtraKey)
		if err != nil {
			tb.Fatalf("extra cert %d: %v", i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			tb.Fatalf("extra cert %d parse: %v", i, err)
		}
		pkcs7CostExtraCert = append(pkcs7CostExtraCert, c)
	}
	return pkcs7CostExtraCert[:n]
}

var (
	pkcs7CostDecoyMu    sync.Mutex
	pkcs7CostDecoyCerts []*x509.Certificate
)

// pkcs7CostDecoyRecipients returns n certificates carrying rc's RSA public key under distinct
// serials, so an envelope addressed to them plus rc.cert makes Decrypt walk n non-matching
// RecipientInfos before the real one.
func pkcs7CostDecoyRecipients(tb testing.TB, rc *decryptFuzzCert, n int) []*x509.Certificate {
	tb.Helper()
	pkcs7CostDecoyMu.Lock()
	defer pkcs7CostDecoyMu.Unlock()
	for len(pkcs7CostDecoyCerts) < n {
		i := len(pkcs7CostDecoyCerts)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(100 + i)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("pkcs7 cost decoy %d", i)},
			NotBefore:             time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageKeyEncipherment,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, rc.cert, &rc.key.PublicKey, rc.key)
		if err != nil {
			tb.Fatalf("decoy %d: %v", i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			tb.Fatalf("decoy %d parse: %v", i, err)
		}
		pkcs7CostDecoyCerts = append(pkcs7CostDecoyCerts, c)
	}
	return pkcs7CostDecoyCerts[:n]
}

// pkcs7CostAttrs returns n distinct extra signed attributes.
func pkcs7CostAttrs(n int) []pkcs7.Attribute {
	out := make([]pkcs7.Attribute, n)
	for i := range out {
		out[i] = pkcs7.Attribute{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, i}, Value: fmt.Sprintf("attr-%d", i)}
	}
	return out
}

var (
	pkcs7CostPKIMu sync.Mutex
	pkcs7CostPKI   *verifyFuzzPKI
	pkcs7CostRC    *decryptFuzzCert
)

// pkcs7CostVerifyPKI is the 2-tier ECDSA PKI of the verify harness, built once per process.
func pkcs7CostVerifyPKI(tb testing.TB) *verifyFuzzPKI {
	tb.Helper()
	pkcs7CostPKIMu.Lock()
	defer pkcs7CostPKIMu.Unlock()
	if pkcs7CostPKI == nil {
		pkcs7CostPKI = buildVerifyFuzzPKI(tb)
	}
	return pkcs7CostPKI
}

// pkcs7CostRecipient is the RSA-2048 recipient of the decrypt harness, built once per process.
func pkcs7CostRecipient(tb testing.TB) *decryptFuzzCert {
	tb.Helper()
	pkcs7CostPKIMu.Lock()
	defer pkcs7CostPKIMu.Unlock()
	if pkcs7CostRC == nil {
		pkcs7CostRC = buildDecryptFuzzCert(tb)
	}
	return pkcs7CostRC
}

// pkcs7CostPSK is the 8-byte DES key of the PSK harnesses (the library's default content
// encryption algorithm is DES-CBC).
var pkcs7CostPSK = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
