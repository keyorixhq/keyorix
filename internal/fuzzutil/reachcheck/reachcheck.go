// Package reachcheck is the non-vacuity oracle: a sequence or oracle harness
// calls Reached(state) at the key states its assertions depend on ("a revoke
// happened before the read", "a restore ran after a fault", "impersonation was
// active during the check", "a retry followed an error"), and declares with
// Declare the states it must reach. A package's TestMain runs the tests
// through Run; when a harness that ran declared a state that no input of the
// run reached, the run fails and says which.
//
// The point is the Antithesis "Sometimes" assertion: an oracle that is green
// because the state it guards was never entered proves nothing. A declared
// state that the seed corpus does not reach is a finding about the corpus or
// the harness, not a reason to weaken the declaration.
//
// Run checks only plain test runs (the seed corpus). Under -fuzz the
// coordinator process sees only the seed phase and the workers run in other
// processes, so there Run prints the counts and never fails the run.
package reachcheck

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"sort"
	"sync"
)

// Registry counts states and holds declarations. The package-level functions
// use one process-wide Registry; tests of the helper use their own.
type Registry struct {
	mu       sync.Mutex
	counts   map[string]int64
	declared map[string]map[string]bool // harness -> states
	open     map[string]string          // "harness: state" -> reason
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{counts: map[string]int64{}, declared: map[string]map[string]bool{}, open: map[string]string{}}
}

// Reached counts one visit to state.
func (r *Registry) Reached(state string) {
	r.mu.Lock()
	r.counts[state]++
	r.mu.Unlock()
}

// Declare states that harness, which is running now, must reach each of
// states at least once before the run ends. Call it after the harness has
// passed its own skip checks: a harness that skipped never declares.
func (r *Registry) Declare(harness string, states ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.declared[harness] == nil {
		r.declared[harness] = map[string]bool{}
	}
	for _, s := range states {
		r.declared[harness][s] = true
	}
}

// KnownOpen records that harness declares state but its seed corpus is known
// not to reach it yet, with the reason. The declaration stays; the run does
// not fail for it. A known-open state that IS reached fails the run, so the
// entry is removed as soon as the corpus is fixed.
func (r *Registry) KnownOpen(harness, state, reason string) {
	if reason == "" {
		panic("reachcheck: KnownOpen needs a reason")
	}
	r.mu.Lock()
	r.open[harness+": "+state] = reason
	r.mu.Unlock()
}

// Count is the number of visits to state so far.
func (r *Registry) Count(state string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[state]
}

// Report writes the reach count of every declared state and every other
// state that was reached, and returns the declared states with a zero count
// as "harness: state". Output order is stable.
func (r *Registry) Report(w io.Writer) (unreached []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	var harnesses []string
	for h := range r.declared {
		harnesses = append(harnesses, h)
	}
	sort.Strings(harnesses)
	for _, h := range harnesses {
		var states []string
		for s := range r.declared[h] {
			states = append(states, s)
		}
		sort.Strings(states)
		for _, s := range states {
			seen[s] = true
			n := r.counts[s]
			_, _ = fmt.Fprintf(w, "reachcheck: harness=%s state=%s count=%d\n", h, s, n)
			if n == 0 {
				unreached = append(unreached, h+": "+s)
			}
		}
	}
	var rest []string
	for s := range r.counts {
		if !seen[s] {
			rest = append(rest, s)
		}
	}
	sort.Strings(rest)
	for _, s := range rest {
		_, _ = fmt.Fprintf(w, "reachcheck: harness=- state=%s count=%d\n", s, r.counts[s])
	}
	return unreached
}

// Finish prints the report to w and returns the exit code for the run: code
// unchanged, or 1 when code was 0, enforce is set and a declared state was
// never reached.
func (r *Registry) Finish(w io.Writer, code int, enforce bool) int {
	unreached := r.Report(w)
	var failed bool
	r.mu.Lock()
	open := map[string]string{}
	maps.Copy(open, r.open)
	r.mu.Unlock()
	for _, u := range unreached {
		if reason, ok := open[u]; ok {
			_, _ = fmt.Fprintf(w, "reachcheck: known-open, not reached — %s (%s)\n", u, reason)
			delete(open, u)
			continue
		}
		_, _ = fmt.Fprintf(w, "reachcheck: FAIL declared state never reached by this run — %s\n", u)
		failed = true
	}
	// A known-open entry for a declared state that was reached is stale.
	var stale []string
	for k := range open {
		stale = append(stale, k)
	}
	sort.Strings(stale)
	for _, k := range stale {
		if r.declaredKey(k) {
			_, _ = fmt.Fprintf(w, "reachcheck: FAIL known-open state is now reached, remove the entry — %s\n", k)
			failed = true
		}
	}
	if !failed || !enforce {
		return code
	}
	if code == 0 {
		return 1
	}
	return code
}

// declaredKey reports whether "harness: state" is a declared state.
func (r *Registry) declaredKey(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for h, states := range r.declared {
		for s := range states {
			if h+": "+s == key {
				return true
			}
		}
	}
	return false
}

var std = NewRegistry()

// Reached counts one visit to state in the process-wide registry.
func Reached(state string) { std.Reached(state) }

// Declare declares required states for the running harness in the
// process-wide registry.
func Declare(harness string, states ...string) { std.Declare(harness, states...) }

// KnownOpen registers a declared state the corpus is known not to reach.
func KnownOpen(harness, state, reason string) { std.KnownOpen(harness, state, reason) }

// Count is the process-wide count of state.
func Count(state string) int64 { return std.Count(state) }

// Run is for a package's TestMain: os.Exit(reachcheck.Run(m.Run)). It runs the
// tests, prints the counts to stderr and, in a plain test run, fails when a
// declared state was never reached.
func Run(run func() int) int {
	code := run()
	if isFuzzWorker() {
		return code
	}
	return std.Finish(os.Stderr, code, !isFuzzing())
}

func flagValue(name string) string {
	if f := flag.Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

func isFuzzing() bool    { return flagValue("test.fuzz") != "" }
func isFuzzWorker() bool { return flagValue("test.fuzzworker") == "true" }
