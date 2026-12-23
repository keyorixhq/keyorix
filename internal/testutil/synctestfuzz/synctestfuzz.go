// Package synctestfuzz is the shared machinery of the virtual-time fuzz
// harnesses (SYNCTEST-HARNESS-1, docs/fuzzing/synctest-virtual-time.md). It
// turns fuzz bytes into a short, bounded schedule of operations interleaved
// with virtual-time advances, and runs one schedule inside a testing/synctest
// bubble under a real-time hang watchdog.
//
// What the bubble gives a harness for free: time.Now, time.Sleep, timers,
// tickers and context deadlines created inside it run on a fake clock that
// advances only when every goroutine in the bubble is durably blocked, so a
// 30-minute backoff costs no real time and lands on the exact nanosecond; a
// bubble whose goroutines are all blocked with no timer pending fails the
// input ("deadlock: all goroutines in bubble are blocked"), and a goroutine
// still blocked when the schedule returns fails it too ("main bubble
// goroutine has exited but blocked goroutines remain").
//
// What the bubble does NOT catch, and why Run adds a watchdog: a goroutine
// blocked on a sync.Mutex, on I/O or in a system call is not durably blocked.
// While one is, the fake clock never advances, so a lock held across a timer
// (the holder sleeps, another goroutine waits for the lock) is a real-time
// hang, not a deadlock panic, and the Go fuzz engine has no per-input hang
// timeout. Run converts that hang into a crash with every goroutine's stack
// after HangBudget of real time. A schedule normally finishes in well under a
// millisecond of real time, so the budget only detects hangs; it does not
// enforce speed.
//
// Test-only: nothing outside *_test.go files may import this package.
package synctestfuzz

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Step is one decoded schedule entry: an operation, its raw argument, and how
// much virtual time passes after it.
type Step struct {
	Op      byte          // operation selector, already reduced modulo the caller's op count
	Arg     byte          // raw argument byte; the harness interprets it
	Advance time.Duration // virtual time to sleep after the operation
}

// Decode turns fuzz bytes into at most maxSteps steps, three bytes per step:
// op (mod ops), arg, and an index into advances. A trailing partial step is
// ignored. The same bytes always decode to the same schedule, so a crasher
// replays identically. The advance table is the caller's: it keeps every
// sleep bounded and puts the component's own boundaries (its interval, its
// leeway, one tick either side) within reach of a short input.
func Decode(data []byte, ops, maxSteps int, advances []time.Duration) []Step {
	if ops <= 0 || maxSteps <= 0 || len(advances) == 0 {
		panic("synctestfuzz.Decode: ops, maxSteps and advances must be positive")
	}
	n := min(len(data)/3, maxSteps)
	steps := make([]Step, 0, n)
	for i := range n {
		b := data[3*i : 3*i+3]
		steps = append(steps, Step{
			Op:      byte(int(b[0]) % ops & 0xff),
			Arg:     b[1],
			Advance: advances[int(b[2])%len(advances)],
		})
	}
	return steps
}

// Seed encodes steps given as (op, arg, advance index) triples back into fuzz
// bytes, for writing seeds by hand.
func Seed(steps ...[3]byte) []byte {
	out := make([]byte, 0, 3*len(steps))
	for _, s := range steps {
		out = append(out, s[0], s[1], s[2])
	}
	return out
}

// HangBudgetEnv overrides HangBudget (a Go duration such as "2s"). The
// planted-defect tests set it in their child process so a planted hang is
// reported in seconds.
const HangBudgetEnv = "SYNCTESTFUZZ_HANG_BUDGET"

// HangBudget is the real time one schedule may take before Run reports a
// hang. Generous on purpose: it detects a stuck bubble, it is not a speed
// limit.
const HangBudget = 30 * time.Second

// HangMarker starts the message Run prints when the watchdog fires.
const HangMarker = "synctestfuzz: hang:"

func hangBudget() time.Duration {
	if v := os.Getenv(HangBudgetEnv); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return HangBudget
}

// Run runs f inside a fresh synctest bubble (synctest.Test), with a real-time
// watchdog armed outside the bubble. It must be called from outside any
// bubble: from a test, or from an f.Fuzz callback (synctest.Test does not go
// through T.Run, so the fuzz callback's T may start a bubble).
//
// Everything the schedule needs (the component under test, its channels,
// timers and contexts) must be created inside f, so that it belongs to the
// bubble: a channel made outside the bubble is not durably blocking.
func Run(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	budget := hangBudget()
	name := t.Name()
	wd := time.AfterFunc(budget, func() { reportHang(name, budget) })
	defer wd.Stop()
	synctest.Test(t, f)
}

// reportHang prints every goroutine's stack and crashes the process, which
// the fuzz engine records as a failing input and `go test` as a failure.
func reportHang(name string, budget time.Duration) {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	fmt.Fprintf(os.Stderr, "%s %s still running after %s of real time. A goroutine in the bubble is blocked on something that is not durably blocking (a sync.Mutex, I/O, a channel made outside the bubble) while the others wait for virtual time; the stacks below show which.\n%s\n", HangMarker, name, budget, buf[:n])
	panic(fmt.Sprintf("%s %s", HangMarker, name))
}

// ChildEnv names the environment variable RunChild sets to the test it
// re-runs, so that test knows it is the child and runs the planted defect.
const ChildEnv = "SYNCTESTFUZZ_CHILD"

// IsChild reports whether this process is RunChild's child for test name.
func IsChild(name string) bool { return os.Getenv(ChildEnv) == name }

// RunChild re-runs the current test binary with only test name selected and
// ChildEnv set to name, plus extraEnv ("K=V"), and returns the child's
// combined output and whether it failed (exited non-zero). A planted defect
// that crashes or hangs the process (a bubble deadlock panic, the watchdog)
// cannot be observed in-process; the parent asserts on the child's output.
func RunChild(t testing.TB, name string, extraEnv ...string) (output string, failed bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.timeout=2m") // #nosec G204 G702 -- re-runs this test binary itself // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- os.Args[0] is this test binary; name is the caller's own test name, never external input
	cmd.Env = append(os.Environ(), ChildEnv+"="+name)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("synctestfuzz: could not start the child test %s: %v", name, err)
		}
		return string(out), true
	}
	return string(out), false
}

// RequireChildFailure runs RunChild and fails t unless the child failed and
// its output contains every one of want.
func RequireChildFailure(t testing.TB, name string, want []string, extraEnv ...string) {
	t.Helper()
	out, failed := RunChild(t, name, extraEnv...)
	if !failed {
		t.Fatalf("child %s passed; the planted defect went undetected. Output:\n%s", name, tail(out))
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("child %s failed, but its output lacks %q. Output:\n%s", name, w, tail(out))
		}
	}
}

func tail(s string) string {
	const limit = 4000
	if len(s) > limit {
		return "..." + s[len(s)-limit:]
	}
	return s
}
