// Package resguard is the shared resource-measurement layer for the repo's fuzz
// targets. It wraps one fuzz input and returns a Cost vector covering the
// resources that real Keyorix defects actually blew — RAM and CPU spikes
// (pkcs7 130 B→1.8 GB, the connector gzip bomb, Azure RetryDelay -1, the bcrypt
// hang) — plus the ones nothing previously metered at all: disk, inodes, fds,
// goroutines, threads, network dials, virtual-time sleeps, log volume and DB
// query cost.
//
// # Why a new package and not an extension of internal/fuzzutil/complexity
//
// complexity is deliberately a pure leaf: it imports only runtime and time so
// it adds nothing to a fuzz binary's coverage map beyond the standard library,
// and it answers exactly one question — did allocation per input byte stay
// bounded. resguard needs testing.TB, syscalls, /proc, http.RoundTripper and
// gorm seams; folding that into complexity would bloat the leaf every alloc
// fuzzer links. So resguard COMPOSES complexity (it calls complexity.Measure
// for the alloc delta rather than re-deriving ReadMemStats — there is no second
// copy of that logic) and adds the environment meters around it. complexity
// stays the thing you reach for when all you want is the alloc ratio.
//
// # Cheap vs expensive meters, and the sampling rate
//
// Cheap meters run on EVERY input: wall clock, process CPU (getrusage),
// goroutines, OS threads, open fds. They cost a getrusage and two small /proc
// reads (~microseconds) and are read as deltas.
//
// Expensive meters run on a SAMPLE: the alloc delta (runtime.ReadMemStats, a
// stop-the-world, taken around fn) and live-heap-after-GC (a full GC, taken
// after fn). An input is sampled when (input index % SampleEvery == 0) OR the
// cheap wall clock already showed it was slow (over SlowWall) — a slow or large
// input is exactly the one worth paying to measure. A slow-promoted input gets
// only the live-heap sample: fn has already run without the alloc delta, so its
// AllocBytes/Mallocs stay a structural zero and Cost.AllocSampled is false. The
// stock `go test -fuzz` engine does not expose "this input found new coverage"
// to the target, so that third trigger from the task is approximated by the
// slow-wall trigger (documented, not silently dropped). Measured overhead of the
// expensive path on this host is logged by the package test
// (TestExpensiveSampleOverhead).
//
// # Live-heap meter semantics: a per-input DELTA, not an absolute (RG3)
//
// The live-heap meter reports Cost.LiveHeap as a per-input DELTA: the live
// (post-GC) heap AFTER fn minus the live (post-GC) heap captured immediately
// BEFORE fn, clamped at 0. It answers "how much live heap did THIS input retain",
// never "how big is the process heap right now". That distinction is the whole
// point: a fuzz worker accumulates reachable heap across iterations (the engine's
// corpus and coverage maps, plus any caches in the code under test), so an
// ABSOLUTE live-heap reading charges every later input for memory it did not
// cause. RG3's reported crasher was exactly that — a 2-byte input measured at
// ~107 MB absolute live heap against a ~7.4 MB per-byte budget (amp 14.5×),
// where the 107 MB was accumulation, not amplification; replaying the input in a
// fresh process passed. The delta removes the accumulation via the pre-fn
// baseline, so a tiny input scores ~0 while an input that genuinely retains a lot
// of live heap still scores high and still fails both the per-byte slope and the
// absolute AbsMax ceiling (resguard_test.go's planted-defect proof).
//
// Two carve-outs follow from this:
//   - The pre-fn GC baseline is taken only on an ON-CADENCE sample (index %
//     SampleEvery == 0). A slow-wall-PROMOTED input (a cheap input that ran over
//     SlowWall) has no pre-fn baseline, so its LiveHeap delta is 0 — not
//     attributable — exactly as AllocBytes/Mallocs are already 0 on that path.
//   - Cost.LiveHeapAbs carries the ABSOLUTE post-GC live heap for the one
//     consumer that genuinely needs it: Drift, which watches the absolute floor
//     creep up over many inputs (a leak), a shape no single-input delta can see.
//     A per-input budget must never read LiveHeapAbs.
//
// # Application meters are seams, not magic
//
// Network, virtual-sleep, log-byte and DB meters can only see what the harness
// routes through the seam this package hands it (NetMeter's Transport/Dialer,
// SleepClock, LogMeter's Writer, the gorm DB plugin). Code that bypasses the
// seam is invisible — which is itself the point of the air-gap oracle: the
// NetMeter's dialer FAILS any non-loopback dial, so code that reaches for the
// real network instead of the hardened client (ADR #1949) is caught.
//
// Test-only: nothing outside *_test.go may import this package (enforced by
// TestResguardImportedOnlyFromTests).
package resguard

import (
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/complexity"
)

// procStats is one sample of the cheap per-process meters (see platform_*.go).
type procStats struct {
	ok         bool
	cpu        time.Duration
	threads    int
	openFDs    int
	writeBytes uint64
}

// Cost is the measured cost of a single fuzz input. Fields measured only on a
// sampled input (see package doc) are zero on an unsampled input; Sampled and
// AllocSampled say which were measured, so a budget never compares an
// unmeasured zero against a ceiling.
type Cost struct {
	InputLen int
	// Sampled: LiveHeap was measured (an on-cadence or slow-promoted input).
	Sampled bool
	// AllocSampled: AllocBytes/Mallocs were measured (complexity.Measure ran
	// around fn). Only on-cadence inputs; a slow-promoted input has Sampled
	// true and AllocSampled false.
	AllocSampled bool
	// WindowShared: this input ran while another measured window stayed open past
	// measureLockWait (INV-RES-measure-windows-serialized), so it was not
	// serialised; Sampled and AllocSampled are false and its alloc and live-heap
	// meters are unmeasured, never a measured zero.
	WindowShared bool

	// Cheap meters (every input). CPU/Threads/OpenFDs are process-wide deltas
	// and advisory under -parallel>1 (see platform_linux.go caveat).
	Wall       time.Duration
	CPU        time.Duration
	Goroutines int
	Threads    int
	OpenFDs    int

	// Expensive meters: AllocBytes/Mallocs when AllocSampled, LiveHeap when
	// Sampled (they force a ReadMemStats/GC).
	AllocBytes uint64
	Mallocs    uint64
	// LiveHeap is the per-input live-heap DELTA: HeapAlloc after a forced GC at
	// the end of this input MINUS HeapAlloc after a forced GC taken immediately
	// before fn ran, clamped at 0. It attributes to THIS input only the live
	// (reachable, post-GC) heap it retained — not the heap the fuzz worker
	// accumulated across earlier iterations (corpus, coverage maps, caches),
	// which an absolute reading folds in and which produced the RG3 false
	// positive. This is the value the per-input `live_heap` budget meter judges.
	//
	// It is 0 on a slow-wall-PROMOTED input (a cheap-cadence input that ran over
	// SlowWall): no pre-fn GC baseline was taken for it, so a per-input delta is
	// not attributable — exactly as AllocBytes/Mallocs are 0 on that path. Such
	// inputs still populate LiveHeapAbs for Drift. See the package doc "live-heap
	// meter semantics" section.
	LiveHeap uint64
	// LiveHeapAbs is the ABSOLUTE live heap (HeapAlloc after a forced GC) at the
	// end of this input. It is what Drift watches for a slow cross-input leak (a
	// floor that creeps up over many inputs, which a per-input delta never sees).
	// It is NOT a per-input cost and must never be fed to a per-input budget.
	LiveHeapAbs uint64

	// Cheap every-input meters. WriteBytes is /proc/self/io write_bytes delta
	// (Linux) and reads ~0 on a tmpfs TMPDIR; the disk fields are the TempDir
	// walk growth and are the reliable disk meter there.
	WriteBytes uint64

	// Disk: growth of the TempDir tree across the input (every input).
	DiskFiles    int
	DiskDirs     int
	DiskSymlinks int
	DiskBytes    int64
	DiskBlocks   int64

	// Application meters (every input, but only count what the seams saw).
	Dials            int
	NonLoopbackDials int
	NetBytesIn       int64
	NetBytesOut      int64
	Sleep            time.Duration
	LogBytes         int64
	DBQueries        int
	DBRows           int64

	// KDF: password-hash / key-derivation invocations routed through the
	// internal/kdfmeter seam (only counts what the KDFMeter observer saw).
	KDFGenerates int
	KDFCompares  int
}

// Options configures a Probe. The zero value is usable: SampleEvery defaults to
// defaultSampleEvery and SlowWall to defaultSlowWall.
type Options struct {
	// TempDir is the directory whose growth the disk meter watches. Pass
	// t.TempDir() (or the staging root a target writes under). "" disables the
	// disk meter.
	TempDir string
	// SampleEvery N means the expensive meters fire on inputs 0, N, 2N, …
	// 0 selects defaultSampleEvery.
	SampleEvery int
	// SlowWall forces an expensive sample on any input slower than this even if
	// it is not on the sampling cadence. 0 selects defaultSlowWall.
	SlowWall time.Duration
	// Net, Clock, Log, DB, KDF are the application-meter seams. Leave any nil to
	// skip that meter; the Probe reads and resets whichever are set.
	Net   *NetMeter
	Clock *SleepClock
	Log   *LogMeter
	DB    *DBMeter
	KDF   *KDFMeter
}

const (
	defaultSampleEvery = 64
	defaultSlowWall    = 100 * time.Millisecond
)

// cheapAllocReport is the smallest off-cadence allocation delta reported from the
// cheap counter (128 MiB). The counter is process-wide and flushed per span, so it
// is trusted only for gross amplification: it must clear, with room for background
// allocation in a busy test process, the largest legitimate absolute budget in the
// repo, or those inputs would be judged on a noisier reading than the exact one
// their budget was calibrated on. That budget is server/authzdiff's alloc_bytes
// (abs_max 38.6 MB: a whole authz comparison on two backends). At 32 MiB it failed
// FuzzAuthzDiff/seed#1 in the merge queue, a 41.6 MB reading taken while earlier
// tests' background goroutines were still running. TestCheapAllocReportClearsAuthzBudget
// pins the margin.
const cheapAllocReport = 128 << 20

var cheapSample = metrics.Sample{Name: "/gc/heap/allocs:bytes"}

// cheapAllocs returns the process-wide cumulative heap allocation in bytes from
// runtime/metrics: no stop-the-world, no GC. ok is false if the runtime does not
// provide the metric.
func cheapAllocs() (bytes uint64, ok bool) {
	smp := []metrics.Sample{cheapSample}
	metrics.Read(smp)
	if smp[0].Value.Kind() != metrics.KindUint64 {
		return 0, false
	}
	return smp[0].Value.Uint64(), true
}

// Probe is created once per testing.F (before f.Fuzz) and measures each input.
// The stock engine runs one body at a time per process (-parallel forks worker
// processes, not goroutines, for the body), so one Probe per F is correct for
// -parallel too. Measure may still be called concurrently, on one Probe or across
// Probes: every Measure in the process holds measureMu for its whole window
// (INV-RES-measure-windows-serialized). That serialises the windows, not the
// seams: Options.Net/Clock/Log/DB/KDF are reset and read per window, and a
// goroutine outside any Measure that uses them still lands in the open one.
type Probe struct {
	opts  Options
	n     atomic.Int64
	drift *Drift
}

// New builds a Probe. tb is used only to default TempDir to tb-independent
// values and for symmetry with the rest of the fuzz helpers; the Probe does not
// retain tb.
func New(tb testing.TB, opts Options) *Probe {
	tb.Helper()
	if opts.SampleEvery <= 0 {
		opts.SampleEvery = defaultSampleEvery
	}
	if sampleEveryOverride > 0 { // measurement seam, off by default: costlog.go
		opts.SampleEvery = sampleEveryOverride
	}
	if opts.SlowWall <= 0 {
		opts.SlowWall = defaultSlowWall
	}
	// Build fuzzutil.Guard's one-time state (stall monitor, pooled runner and
	// timer) now, so the first measured input that calls Guard is not charged for
	// it (INV-FUZZUTIL-first-guard-call-allocates-nothing-extra).
	fuzzutil.Prime()
	return &Probe{opts: opts, drift: newDrift()}
}

// measureMu serialises every Probe.Measure in the process, so no two measured
// windows overlap (INV-RES-measure-windows-serialized). alloc_bytes/mallocs are a
// whole-process ReadMemStats delta and live_heap a whole-process post-GC delta, so
// without it an input measured while another was running was charged for the
// other's allocations. What it does NOT exclude: goroutines outside any Measure
// (the fuzz engine, the stall monitor, a goroutine an earlier input leaked, test
// code running beside a Measure) still allocate into the open window. It is not
// re-entrant: fn must not call Measure.
//
// A window can also be held forever: a target that calls Measure INSIDE a
// fuzzutil.Guard closure (the kinopenapi targets do) leaves the hung fn holding
// measureMu when Guard abandons it on a deadline miss. So Measure never blocks
// unboundedly: lockMeasure waits at most measureLockWait, then runs the input
// UNSERIALISED and says so (Cost.WindowShared, alloc and live-heap meters left
// unmeasured, one stderr line per episode). Later inputs skip the wait while the
// window stays stuck, and serialisation resumes once its fn returns. A waiter
// does not wait at all while a guarded fn that fuzzutil.Guard abandoned is still
// running: its own Guard deadline would otherwise fire first and blame it.
var (
	measureMu    sync.Mutex
	measureStuck atomic.Bool
	// measureLockWait bounds the wait for another window. A Guard-wrapped call
	// is abandoned after at most 2·GuardTimeout (deadline plus freeze grace), so a
	// window still held after that belongs to an abandoned fn. A var so the
	// package test can shorten it.
	measureLockWait = 2 * fuzzutil.GuardTimeout
)

// lockMeasure takes measureMu and reports true, or reports false when another
// window held it for longer than measureLockWait (or is already known stuck).
// The wait polls TryLock with time.Sleep, which allocates nothing, so a waiter
// does not charge its own bookkeeping to the window it is waiting on.
func lockMeasure() bool {
	if measureMu.TryLock() {
		holdMeasure()
		return true
	}
	if measureStuck.Load() {
		return false
	}
	deadline := time.Now().Add(measureLockWait)
	// In the stock serial fuzz loop a held window with a waiter can only belong to
	// a guarded fn that Guard abandoned (Measure inside Guard), whether it took
	// the window before or after Guard gave up on it: while any abandoned fn is
	// still running, give up at once rather than outwait this input's own Guard
	// deadline, which would blame this input for the earlier hang.
	for fuzzutil.AbandonedRunning() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		if measureMu.TryLock() {
			holdMeasure()
			return true
		}
	}
	if measureMu.TryLock() { // the holder may have just returned
		holdMeasure()
		return true
	}
	if measureStuck.CompareAndSwap(false, true) {
		fmt.Fprintf(os.Stderr, "resguard: another measured window is still open (a guarded fn abandoned inside it, or open for over %s); measuring the following inputs unserialised, with alloc_bytes/mallocs/live_heap NOT measured, until it returns\n", measureLockWait)
	}
	return false
}

// holdMeasure clears the stuck flag for the new holder; measureMu is held.
func holdMeasure() { measureStuck.Store(false) }

// Measure runs fn once and returns its Cost. inputLen is the size in bytes of
// the attacker-controlled input the ratios are measured against — NOT the size
// of any decoded/expanded form, which is exactly what an amplification inflates.
//
// fn must drive exactly one input through the code under test. The seams
// (Options.Net/Clock/Log/DB) are read and reset around fn, so their counts are
// this input's alone. Concurrent calls run one at a time (measureMu); an input
// that could not get the window (lockMeasure) comes back with WindowShared set
// and its alloc and live-heap meters unmeasured.
func (p *Probe) Measure(inputLen int, fn func()) Cost {
	serialised := lockMeasure()
	if serialised {
		defer measureMu.Unlock()
	}
	n := p.n.Add(1) - 1
	// cadence is the on-schedule expensive sample; expensive may ALSO become
	// true below when a cheap input turns out slow (slow-wall promotion). Only a
	// cadence input gets a pre-fn GC baseline, so only it can report a live-heap
	// DELTA; a promoted input reports LiveHeapAbs for Drift but a 0 delta.
	// An unserialised input shares the process with another open window, so its
	// whole-process deltas are not its own: it is never sampled.
	cadence := serialised && n%int64(p.opts.SampleEvery) == 0
	expensive := cadence

	p.resetSeams()

	// Post-GC live-heap baseline for THIS input, taken before fn and before the
	// proc-stat baseline so the baseline GC's own CPU is not charged to the input.
	// Only on a cadence sample: the GC is the expensive part we pay on schedule.
	var baseHeap uint64
	if cadence {
		baseHeap = liveHeapGC()
	}

	before := readProcStats()
	g0 := runtime.NumGoroutine()
	// The disk-walk is a CHEAP meter (every input): a fresh per-input TempDir is
	// a small tree, and on a tmpfs TMPDIR /proc/self/io write_bytes reads ~0 (no
	// block-layer writes), so the walk is the only reliable disk meter there.
	var diskBefore diskSnap
	watch := p.opts.TempDir != ""
	if watch {
		diskBefore = walkDisk(p.opts.TempDir)
	}

	c := Cost{InputLen: inputLen, WindowShared: !serialised}
	if expensive {
		cc := complexity.Measure(fn) // reuses complexity's exact ReadMemStats delta
		c.Wall = cc.Wall
		c.AllocBytes = cc.AllocBytes
		c.Mallocs = cc.AllocObjects
		c.AllocSampled = true
	} else {
		a0, cheapOK := cheapAllocs()
		start := time.Now()
		fn()
		c.Wall = time.Since(start)
		// An off-cadence input that allocated a lot is exactly the amplification
		// this package exists to catch, and it would otherwise go unmeasured
		// (AllocSampled false: the budget skips alloc_bytes/mallocs). The runtime
		// keeps a cumulative allocation counter that costs a metrics read, not a
		// stop-the-world, so read it around every off-cadence input and keep the
		// delta when it is large. Windows are serialised, so the delta is this
		// input's apart from background goroutines; below cheapAllocReport it is
		// too coarse to trust and the meter stays unmeasured, as before.
		// Bytes only: the object counter is too coarse to judge a malloc budget that was
		// calibrated on exact ReadMemStats deltas, so Mallocs stays 0 on this path.
		if a1, ok := cheapAllocs(); serialised && cheapOK && ok && a1-a0 >= cheapAllocReport {
			c.AllocBytes, c.AllocSampled = a1-a0, true
		}
		// A cheap input that turned out slow earns the live-heap sample. It does
		// NOT get an alloc sample: fn ran without complexity.Measure, so the alloc
		// fields stay unmeasured and AllocSampled stays false.
		if serialised && c.Wall > p.opts.SlowWall {
			expensive = true
		}
	}

	after := readProcStats()
	g1 := runtime.NumGoroutine()
	c.Goroutines = g1 - g0
	if before.ok && after.ok {
		c.CPU = after.cpu - before.cpu
		c.Threads = after.threads - before.threads
		c.OpenFDs = after.openFDs - before.openFDs
		c.WriteBytes = after.writeBytes - before.writeBytes
	}
	if watch {
		d := walkDisk(p.opts.TempDir).sub(diskBefore)
		c.DiskFiles, c.DiskDirs, c.DiskSymlinks = d.files, d.dirs, d.symlinks
		c.DiskBytes, c.DiskBlocks = d.bytes, d.blocks
	}

	c.Sampled = expensive
	if expensive {
		afterHeap := liveHeapGC()
		c.LiveHeapAbs = afterHeap
		if cadence {
			// Per-input delta: live heap retained BY this input, with the heap
			// accumulated by earlier iterations removed by the pre-fn baseline.
			c.LiveHeap = heapDelta(afterHeap, baseHeap)
		}
		// Promoted (expensive && !cadence): no pre-fn baseline exists, so the
		// delta is not attributable and LiveHeap stays 0 (documented gap, same
		// as AllocBytes/Mallocs on the promoted path).
	}

	p.readSeams(&c)
	return c
}

func (p *Probe) resetSeams() {
	if p.opts.Net != nil {
		p.opts.Net.reset()
	}
	if p.opts.Clock != nil {
		p.opts.Clock.reset()
	}
	if p.opts.Log != nil {
		p.opts.Log.reset()
	}
	if p.opts.DB != nil {
		p.opts.DB.reset()
	}
	if p.opts.KDF != nil {
		p.opts.KDF.reset()
	}
}

func (p *Probe) readSeams(c *Cost) {
	if p.opts.Net != nil {
		c.Dials, c.NonLoopbackDials, c.NetBytesIn, c.NetBytesOut = p.opts.Net.read()
	}
	if p.opts.Clock != nil {
		c.Sleep = p.opts.Clock.Total()
	}
	if p.opts.Log != nil {
		c.LogBytes = p.opts.Log.Bytes()
	}
	if p.opts.DB != nil {
		c.DBQueries, c.DBRows = p.opts.DB.read()
	}
	if p.opts.KDF != nil {
		c.KDFGenerates, c.KDFCompares = p.opts.KDF.read()
	}
}

// liveHeapGC forces a GC and returns the live (reachable) heap. Expensive;
// sampled callers only. A single GC settles finalizer-reachable garbage so the
// reading is truly-live memory, not transient allocation. Measure reads it twice
// per cadence sample (before and after fn) to attribute a per-input live-heap
// delta; once per promoted input (after fn only) to feed Drift the absolute.
func liveHeapGC() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// heapDelta is after-before clamped at 0: a single input can only ADD live heap;
// a GC that freed more than fn retained (after < before, e.g. earlier garbage
// collected during this input's GC) is a 0 delta, never a negative cost.
func heapDelta(after, before uint64) uint64 {
	if after <= before {
		return 0
	}
	return after - before
}

// WatchDir points the disk meter at dir for subsequent Measure calls. Use it
// when the harness creates a fresh t.TempDir() per input (the common shape), so
// one Probe built per testing.F can still watch each input's own staging tree.
func (p *Probe) WatchDir(dir string) { p.opts.TempDir = dir }

// Platform reports the meter backend ("linux" / "unsupported"); handy in a
// target's t.Logf so a run on an unsupported OS is self-documenting.
func Platform() string { return platformName }
