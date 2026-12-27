package http

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// adrRecTB records what one fuzz input reports (every Error, Fatal and Skip)
// instead of failing the subtest, so two worlds can be compared verdict for
// verdict. Fatal and FailNow end the input's goroutine, as for a real *testing.T.
type adrRecTB struct {
	testing.TB
	mu   sync.Mutex
	msgs []string
}

func (r *adrRecTB) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, s)
}
func (r *adrRecTB) Helper()                           {}
func (r *adrRecTB) Logf(string, ...any)               {}
func (r *adrRecTB) Log(...any)                        {}
func (r *adrRecTB) Errorf(format string, args ...any) { r.add(fmt.Sprintf(format, args...)) }
func (r *adrRecTB) Error(args ...any)                 { r.add(fmt.Sprint(args...)) }
func (r *adrRecTB) Fail()                             { r.add("Fail()") }
func (r *adrRecTB) FailNow()                          { runtime.Goexit() }
func (r *adrRecTB) Fatalf(format string, args ...any) {
	r.add(fmt.Sprintf(format, args...))
	runtime.Goexit()
}
func (r *adrRecTB) Fatal(args ...any) {
	r.add(fmt.Sprint(args...))
	runtime.Goexit()
}

// adrGateCorpus is the fuzz seeds plus a deterministic spread: every mutation
// kind over rows spread across the enforced claims, with random positions.
func adrGateCorpus() [][4]uint8 {
	corpus := slices.Clone(adrFuzzSeeds)
	rng := rand.New(rand.NewSource(20261227))
	for n := range 24 {
		corpus = append(corpus, [4]uint8{uint8(rng.Intn(256)), uint8(n % adrMutKinds), uint8(rng.Intn(6)), uint8(rng.Intn(6))})
	}
	return thinGateCorpus(corpus, len(adrFuzzSeeds))
}

// adrInputOutcome is the fuzz body without the failure plumbing: what one input
// observed. The original word's per-step outputs and the mutant's verdict are
// compared; a concurrent mutant's own per-step outputs depend on the schedule
// (the oracle accepts every serial order), so for that kind the verdict stands
// for it.
func adrInputOutcome(tb testing.TB, claims []adrClaim, exceptions map[string]bool, in [4]uint8, tpl *fsmTemplate, t0 time.Time) string {
	c := claims[int(in[0])%len(claims)]
	k := int(in[1]) % adrMutKinds
	ev, ok := adrMutate(c.adrWord(), k, int(in[2]), int(in[3]))
	if !ok {
		return "skip: mutation does not apply"
	}
	orig, origOuts, _ := runADRWord(tb, tpl, t0, c.adrWord())
	orig.cl.closeDB()
	verdict, ran := adrMutantVerdict(tb, tpl, t0, c, origOuts, ev, k)
	mut := ""
	if ran && k != adrMutConcurrent {
		outs, status, _ := adrMutantOuts(tb, tpl, t0, ev, k)
		mut = fmt.Sprintf("%q status=%d", outs, status)
	}
	if k == adrMutConcurrent {
		// Whether the setup steps of a concurrent mutant all succeed, and so
		// whether it ran or was vacuous, depends on the schedule too.
		return fmt.Sprintf("orig=%q concurrent verdict=%q", origOuts, verdict)
	}
	return fmt.Sprintf("orig=%q ran=%v mutant=%s verdict=%q", origOuts, ran, mut, verdict)
}

// adrOutcomes runs every input as its own subtest (own TempDir, i18n and log
// setup undone at its end, as a fuzz input has) on the world setup returns, and
// returns the outcome of each, including everything it reported.
func adrOutcomes(t *testing.T, corpus [][4]uint8, setup func(*testing.T) (*fsmTemplate, time.Time)) []string {
	t.Helper()
	claims := adrEnforcedClaims(t)
	exceptions := loadADRExceptions(t)
	out := make([]string, len(corpus))
	for i, in := range corpus {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if exceptions[claims[int(in[0])%len(claims)].id+" "+adrMutNames[int(in[1])%adrMutKinds]] {
				out[i] = "skip: listed exception"
				return
			}
			tpl, t0 := setup(t)
			rec := &adrRecTB{TB: t}
			var res string
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() {
					if r := recover(); r != nil {
						res = fmt.Sprintf("panic: %v", r)
					}
				}()
				res = adrInputOutcome(rec, claims, exceptions, in, tpl, t0)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Minute):
				t.Fatalf("input %d %v did not finish in 2m", i, in)
			}
			out[i] = fmt.Sprintf("%s reported=%q", res, strings.Join(rec.msgs, " | "))
		})
	}
	return out
}

func adrDiffs(want, got []string) []int {
	var d []int
	for i := range want {
		if want[i] != got[i] {
			d = append(d, i)
		}
	}
	return d
}

var (
	adrFreshOnce sync.Once
	adrFreshOut  []string
)

// adrFreshOutcomes is the from-scratch reference: a template built for every
// input, as the fuzz target did before. The gate tests share one run.
func adrFreshOutcomes(t *testing.T, corpus [][4]uint8) []string {
	t.Helper()
	adrFreshOnce.Do(func() {
		adrFreshOut = adrOutcomes(t, corpus, fsmSetup)
	})
	if adrFreshOut == nil {
		t.Fatalf("fresh reference run failed in an earlier test")
	}
	return adrFreshOut
}

// TestADRTemplateEquivalence: every input ends with the identical per-step
// outputs, mutant outputs and verdict on a template built for it and on the one
// per-worker template, in corpus order and in reverse.
func TestADRTemplateEquivalence(t *testing.T) {
	corpus := adrGateCorpus()
	fresh := adrFreshOutcomes(t, corpus)
	ran := 0
	for _, o := range fresh {
		if strings.Contains(o, "ran=true") {
			ran++
		}
	}
	if ran < len(corpus)/3 {
		t.Fatalf("only %d of %d inputs ran a mutant: the corpus proves little", ran, len(corpus))
	}
	var w adrWorker
	fwd := adrOutcomes(t, corpus, w.setup)
	if d := adrDiffs(fresh, fwd); len(d) > 0 {
		t.Fatalf("shared template diverges from a per-input build (forward) on %d/%d inputs, first %d (%v):\nfresh:  %s\nshared: %s", len(d), len(corpus), d[0], corpus[d[0]], fresh[d[0]], fwd[d[0]])
	}
	rev := slices.Clone(corpus)
	slices.Reverse(rev)
	var w2 adrWorker
	revOut := adrOutcomes(t, rev, w2.setup)
	slices.Reverse(revOut)
	if d := adrDiffs(fresh, revOut); len(d) > 0 {
		t.Fatalf("shared template diverges from a per-input build (reversed) on %d/%d inputs, first %d (%v):\nfresh:  %s\nshared: %s", len(d), len(corpus), d[0], corpus[d[0]], fresh[d[0]], revOut[d[0]])
	}
	t.Logf("%d inputs, %d ran a mutant, all equal forward and reversed", len(corpus), ran)
}

// adrSharedDBWorker returns a worker whose every query is served by ONE
// database restored once from the template image, with no per-query restore.
func adrSharedDBWorker(t *testing.T, base *adrWorker) (*adrWorker, *gorm.DB) {
	t.Helper()
	shared := fuzzworld.OpenSQLiteFromImage(t, base.tpl.image)
	leaky := *base.tpl
	leaky.open = func(testing.TB) (*gorm.DB, func()) { return shared, func() {} }
	return &adrWorker{tpl: &leaky, t0: base.t0}, shared
}

// TestADRTemplateEquivalence_PlantedLeak proves the gate can fail: one database
// shared by every query (no restore), so sessions, tokens and users survive
// from one run to the next, must be reported as diverging.
func TestADRTemplateEquivalence_PlantedLeak(t *testing.T) {
	corpus := adrGateCorpus()
	fresh := adrFreshOutcomes(t, corpus)
	var base adrWorker
	base.tpl, base.t0 = fsmSetup(t)
	leaky, _ := adrSharedDBWorker(t, &base)
	got := adrOutcomes(t, corpus, leaky.setup)
	d := adrDiffs(fresh, got)
	if len(d) == 0 {
		t.Fatalf("planted leak (one database shared across queries) was NOT detected: the gate is vacuous")
	}
	t.Logf("planted leak detected on %d/%d inputs", len(d), len(corpus))
}

// TestADRTemplateEquivalence_DirtyTemplate is the second red check: a template
// whose image was captured AFTER inputs ran (their sessions and audit rows in
// it) must be reported as diverging.
func TestADRTemplateEquivalence_DirtyTemplate(t *testing.T) {
	corpus := adrGateCorpus()
	fresh := adrFreshOutcomes(t, corpus)
	var base adrWorker
	base.tpl, base.t0 = fsmSetup(t)
	leaky, shared := adrSharedDBWorker(t, &base)
	adrOutcomes(t, corpus[:8], leaky.setup)
	path := filepath.Join(t.TempDir(), "dirty.db")
	if err := shared.Exec("VACUUM INTO ?", path).Error; err != nil {
		t.Fatalf("VACUUM INTO: %v", err)
	}
	image, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	dirty := *base.tpl
	dirty.image = image
	w := adrWorker{tpl: &dirty, t0: base.t0}
	got := adrOutcomes(t, corpus, w.setup)
	d := adrDiffs(fresh, got)
	if len(d) == 0 {
		t.Fatalf("dirty template (used rows in the image) was NOT detected: the gate is vacuous")
	}
	t.Logf("dirty template detected on %d/%d inputs", len(d), len(corpus))
}
