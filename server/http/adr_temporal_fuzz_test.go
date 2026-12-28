package http

// ADR-TEMPORAL-1 item 3: start from an enforced claim's sequence, mutate the
// order of events, and hold the claim's expectation on its last step. A
// mutant run counts only if every step of the original that succeeded still
// succeeds (the setup the claim talks about was rebuilt); otherwise the input
// is skipped as vacuous. A difference a row's ADR explains is listed in
// docs/fuzzing/adr-temporal-exceptions.d/ with the sentence that explains it.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

const adrExceptionsDir = "../../docs/fuzzing/adr-temporal-exceptions.d"

// Mutation kinds.
const (
	adrMutReorder     = iota // swap two events before the last one
	adrMutCacheExpire        // insert cache-expire before position i
	adrMutClock              // insert clock-6m before position i
	adrMutDuplicate          // repeat the event at position i
	adrMutConcurrent         // run the events between the midpoint and the last step concurrently
	adrMutKinds
)

var adrMutNames = [adrMutKinds]string{"reorder", "insert-cache-expire", "insert-clock", "duplicate", "concurrent"}

// adrEvent is one step of a mutant word; orig is its index in the claim's
// word, or -1 for an inserted step or the second copy of a duplicate.
type adrEvent struct {
	sym  string
	orig int
}

// adrMutate returns the mutant word for (kind, i, j), and false when the
// mutation does not apply to this word (it would be the word itself).
func adrMutate(word []string, kind, i, j int) ([]adrEvent, bool) {
	ev := make([]adrEvent, len(word))
	for k, s := range word {
		ev[k] = adrEvent{s, k}
	}
	last := len(word) - 1
	switch kind {
	case adrMutReorder:
		if last < 2 {
			return nil, false
		}
		i, j = i%last, j%last
		if word[i] == word[j] {
			return nil, false
		}
		ev[i], ev[j] = ev[j], ev[i]
	case adrMutCacheExpire, adrMutClock:
		if last < 1 {
			return nil, false
		}
		sym := symCacheExpire
		if kind == adrMutClock {
			sym = symClock6m
		}
		ev = slices.Insert(ev, 1+i%last, adrEvent{sym, -1})
	case adrMutDuplicate: // not the last step: its second copy would be what gets measured
		if last < 1 {
			return nil, false
		}
		i %= last
		ev = slices.Insert(ev, i+1, adrEvent{word[i], -1})
	case adrMutConcurrent:
		if last-len(word)/2 < 2 {
			return nil, false
		}
	}
	return ev, true
}

// adrConcurrentUnsafe are steps that move the shared fake clock; the server
// reads it on every request, so they cannot run beside other steps.
var adrConcurrentUnsafe = []string{symMFAOK, symMFAFail, symOtherLogin, symClock4m, symClock6m, symClock25h}

// runADRConcurrent runs ev[:mid] in order, then each of ev[mid:last] on its
// own copy of the client at the same time, folds the copies' credentials
// back in word order, and runs the last step.
func runADRConcurrent(tb testing.TB, r *adrRun, ev []adrEvent) ([]string, bool) {
	last := len(ev) - 1
	mid := len(ev) / 2
	for _, e := range ev[mid:last] {
		if slices.Contains(adrConcurrentUnsafe, e.sym) {
			return nil, false
		}
	}
	outs := make([]string, len(ev))
	for k := range mid {
		outs[k] = r.adrStep(ev[k].sym)
	}
	copies := make([]*adrRun, last-mid)
	var wg sync.WaitGroup
	for k := range copies {
		copies[k] = r.adrFork(100000 * (k + 1))
		wg.Go(func() { outs[mid+k] = copies[k].adrStep(ev[mid+k].sym) })
	}
	wg.Wait()
	base := r.adrFork(0)
	for _, c := range copies {
		r.adrAbsorb(base, c)
	}
	outs[last] = r.adrStep(ev[last].sym)
	return outs, true
}

// fork copies the client's credentials; the copy shares the server and the
// clock and numbers its requests from seq so source addresses do not collide.
func (r *adrRun) adrFork(seq int) *adrRun {
	cl := *r.cl
	cl.jar = maps.Clone(r.cl.jar)
	cl.reqSeq += seq
	return &adrRun{cl: &cl, other: maps.Clone(r.other), oldSession: r.oldSession}
}

// absorb takes over what a forked step changed relative to base (the state
// all copies were forked from): cookies it set or cleared and any credential
// it minted. Copies are absorbed in word order, so a later step's change wins.
func (r *adrRun) adrAbsorb(base, c *adrRun) {
	for k, v := range c.cl.jar {
		if bv, ok := base.cl.jar[k]; !ok || bv != v {
			r.cl.jar[k] = v
		}
	}
	for k := range base.cl.jar {
		if _, ok := c.cl.jar[k]; !ok {
			delete(r.cl.jar, k)
		}
	}
	if c.cl.pat != base.cl.pat {
		r.cl.pat, r.cl.patID = c.cl.pat, c.cl.patID
	}
	if c.cl.password != base.cl.password {
		r.cl.password, r.cl.pwSeq = c.cl.password, c.cl.pwSeq
	}
	if c.cl.challenge != base.cl.challenge {
		r.cl.challenge = c.cl.challenge
	}
	if !maps.Equal(c.other, base.other) {
		r.other = c.other
	}
	if r.oldSession == "" {
		r.oldSession = c.oldSession
	}
}

// loadADRExceptions: claim id + mutation kind whose mutants may break the
// expectation, each with the ADR sentence that explains why.
func loadADRExceptions(tb testing.TB) map[string]bool {
	tb.Helper()
	out := map[string]bool{}
	for _, f := range readADRTemporalDir(tb, adrExceptionsDir, 6, 2, false) {
		checkADRQuote(tb, "exception "+f[0], f[2], f[3], f[4])
		if !slices.Contains(adrMutNames[:], f[1]) {
			tb.Errorf("exception %s: unknown mutation %q", f[0], f[1])
		}
		out[f[0]+" "+f[1]] = true
	}
	return out
}

func adrEnforcedClaims(tb testing.TB) []adrClaim {
	var out []adrClaim
	for _, c := range loadADRClaims(tb) {
		if c.status == adrEnforced {
			out = append(out, c)
		}
	}
	return out
}

// adrMutantOuts runs one mutant on a fresh server and returns what each step
// observed and the HTTP status of the last one; false when the mutant cannot
// run (a concurrent mutant holding a step that moves the shared clock).
func adrMutantOuts(tb testing.TB, tpl *fsmTemplate, t0 time.Time, ev []adrEvent, kind int) ([]string, int, bool) {
	r := newADRRun(tb, tpl, t0)
	defer r.cl.closeDB()
	var outs []string
	if kind == adrMutConcurrent {
		var ok bool
		if outs, ok = runADRConcurrent(tb, r, ev); !ok {
			return nil, 0, false
		}
	} else {
		outs = make([]string, len(ev))
		for k, e := range ev {
			outs[k] = r.adrStep(e.sym)
		}
	}
	return outs, r.status, true
}

// adrMutantVerdict runs one mutant; it returns "" when the input is vacuous
// or the claim holds, and the failure otherwise.
func adrMutantVerdict(t testing.TB, tpl *fsmTemplate, t0 time.Time, c adrClaim, origOuts []string, ev []adrEvent, kind int) (string, bool) {
	word := c.adrWord()
	outs, status, ok := adrMutantOuts(t, tpl, t0, ev, kind)
	if !ok {
		return "", false
	}
	last := len(ev) - 1
	for k, e := range ev[:last] {
		if e.orig >= 0 && e.orig < len(word)-1 && strings.HasPrefix(origOuts[e.orig], "2") && !strings.HasPrefix(outs[k], "2") {
			return "", false // the setup was not rebuilt: vacuous
		}
	}
	if err := adrCheck(c.expected, outs[last], status); err != nil {
		syms := make([]string, len(ev))
		for k, e := range ev {
			syms[k] = e.sym
		}
		return fmt.Sprintf("%s %s: %v%s", c.id, adrMutNames[kind], err, adrTrace(syms, outs)), true
	}
	return "", true
}

// adrFuzzSeeds is the seed corpus (row, kind, i, j), in a variable so the
// template equivalence gate replays the very same inputs.
var adrFuzzSeeds = [][4]uint8{
	{0, adrMutCacheExpire, 1, 0}, {1, adrMutReorder, 0, 1}, {6, adrMutClock, 1, 0}, {12, adrMutDuplicate, 3, 0},
	{12, adrMutConcurrent, 0, 0}, {13, adrMutCacheExpire, 4, 0}, {20, adrMutConcurrent, 0, 0}, {24, adrMutReorder, 2, 3},
}

// adrWorker is the world one fuzz worker runs every input on: the seeded
// template (bootstrap, three users with hashed passwords, an enrolled MFA
// secret) built once, on the first input that needs it. Every request of every
// input still goes to a NEW server restored from the template's image by
// newFSMClient (new database, core, router and clock; the per-IP failed-token
// limiter is reset there), so what is shared is the read-only image, the
// encryptor, the TOTP secret and the operator's session token.
type adrWorker struct {
	tpl *fsmTemplate
	t0  time.Time
}

// templateFor is fsmSetup for one input: the same per-test environment (i18n, quiet
// logs, both undone when the input ends), with the template reused after the
// first build. The template and t0 are built together, so every query's clock
// starts one TOTP step after the template was built, as with a per-input build.
func (w *adrWorker) templateFor(t *testing.T) (*fsmTemplate, time.Time) {
	t.Helper()
	if w.tpl == nil {
		w.tpl, w.t0 = fsmSetup(t)
		return w.tpl, w.t0
	}
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	quietLogs(t)
	return w.tpl, w.t0
}

func FuzzADRTemporalSequence(f *testing.F) {
	claims := adrEnforcedClaims(f)
	exceptions := loadADRExceptions(f)
	for _, s := range adrFuzzSeeds {
		f.Add(s[0], s[1], s[2], s[3])
	}
	var worker adrWorker
	f.Fuzz(func(t *testing.T, row, kind, i, j uint8) {
		c := claims[int(row)%len(claims)]
		k := int(kind) % adrMutKinds
		if exceptions[c.id+" "+adrMutNames[k]] {
			t.Skipf("%s %s: listed exception", c.id, adrMutNames[k])
		}
		ev, ok := adrMutate(c.adrWord(), k, int(i), int(j))
		if !ok {
			return
		}
		tpl, t0 := worker.templateFor(t)
		orig, origOuts, _ := runADRWord(t, tpl, t0, c.adrWord())
		orig.cl.closeDB()
		if v, _ := adrMutantVerdict(t, tpl, t0, c, origOuts, ev, k); v != "" {
			t.Error(v)
		}
	})
}

// TestADRTemporal_MutantsDeterministic runs every mutation kind at a few
// positions over every enforced row, so the seeds are exercised in CI
// without the fuzzer.
func TestADRTemporal_MutantsDeterministic(t *testing.T) {
	if testing.Short() {
		t.Skip("replays every enforced row about 20 times")
	}
	exceptions := loadADRExceptions(t)
	tpl, t0 := fsmSetup(t)
	start := time.Now()
	runs := 0
	perKind := map[string]int{}
	for _, c := range adrEnforcedClaims(t) {
		orig, origOuts, _ := runADRWord(t, tpl, t0, c.adrWord())
		orig.cl.closeDB()
		for k := range adrMutKinds {
			if exceptions[c.id+" "+adrMutNames[k]] {
				continue
			}
			seen := map[string]bool{}
			for _, ij := range [][2]int{{0, 1}, {1, 2}, {2, 0}, {3, 1}} {
				ev, ok := adrMutate(c.adrWord(), k, ij[0], ij[1])
				key := fmt.Sprint(ev)
				if !ok || seen[key] {
					continue
				}
				seen[key] = true
				runs++
				v, checked := adrMutantVerdict(t, tpl, t0, c, origOuts, ev, k)
				if checked {
					perKind[adrMutNames[k]]++
				}
				if v != "" {
					t.Error(v)
				}
			}
		}
	}
	t.Logf("%d distinct mutants over the enforced rows, checked (setup rebuilt) per kind %v, in %s", runs, perKind, time.Since(start).Round(time.Millisecond))
}
