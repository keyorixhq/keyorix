package core

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/identcanon"
)

// knownCanonGap names the one divergence the oracle reports on the current tree and
// that the code documents as a filed follow-up (storage.GetRoleByName reads the
// raw name column, while role creation enforces uniqueness on the folded name).
// The lookup then answers "not found", it never answers with another role, so only
// the Duplicate direction is excused; "created, yet lookup finds another role" is
// never excused. Tracked in https://github.com/keyorixhq/keyorix/issues/5909. The
// test requires the gap to be present: when it is fixed, this entry must go.
func knownCanonGap(v identcanon.Violation) bool {
	// "raw" fuzz spellings land here when they collide, by case, with a role an
	// earlier input made in the same world; the lookup is the exact-case one.
	return v.Kind == "role" && v.Class == identcanon.SplitIdentity &&
		v.YOutcome == identcanon.Duplicate &&
		(strings.HasPrefix(v.VClass, "case-") || v.VClass == "raw")
}

// surveyKind checks every variant of a fresh base per variant (so cases never
// collide) and returns what the oracle reported plus how many variants reached it.
func surveyKind(t *testing.T, w *canonWorld, a *canonAdapter) (viol []identcanon.Violation, compared, variants int) {
	t.Helper()
	probe := fmt.Sprintf(canonSeeds[a.kind], w.next())
	vs := identcanon.Variants(probe, a.MaxLen())
	for _, v := range vs {
		base := fmt.Sprintf(canonSeeds[a.kind], w.next())
		var pick *identcanon.Variant
		for _, c := range identcanon.Variants(base, a.MaxLen()) {
			if c.Class == v.Class {
				c := c
				pick = &c
			}
		}
		if pick == nil {
			continue
		}
		before := a.tally
		got, ok, err := identcanon.Check(a, base, *pick)
		// X is Created; a second Created is Y accepted as a new object, a Duplicate is Y folded onto X.
		if a.tally[identcanon.Created]-before[identcanon.Created] == 2 {
			t.Logf("  %s: %s accepted as a new object", a.kind, v.Class)
		}
		if a.tally[identcanon.Duplicate] > before[identcanon.Duplicate] {
			t.Logf("  %s: %s refused as a duplicate", a.kind, v.Class)
		}
		if err != nil {
			t.Fatalf("%s %s: %v", a.kind, v.Class, err)
		}
		if ok {
			compared++
			viol = append(viol, got...)
		}
	}
	return viol, compared, len(vs)
}

// TestIdentCanonOracle_RealCore runs the oracle over each identifier kind in the
// real core API. Anything other than the documented gap fails.
//
// What it does NOT verify: path-pattern policies (the tree has none: grants are by
// object id), groups, labels/tags, API-key and token names, environment names,
// SCIM/SSO-sourced names (they reach the same constructors but through other
// entry points), the HTTP/gRPC decoders in front of core, or Postgres collation.
func TestIdentCanonOracle_RealCore(t *testing.T) {
	var lines []string
	for _, kind := range canonKinds {
		w := newCanonWorld(t)
		a := w.adapter(kind)
		viol, compared, variants := surveyKind(t, w, a)
		// Every X create is Created, so subtract them to get what Y did.
		t.Logf("%s: %d variants, %d reached the oracle, %d violations; Y creates: created=%d duplicate=%d rejected=%d failed=%d",
			kind, variants, compared, len(viol), a.tally[identcanon.Created]-compared, a.tally[identcanon.Duplicate], a.tally[identcanon.Rejected], a.tally[identcanon.Failed])
		if compared < variants*9/10 {
			t.Errorf("%s: only %d of %d variants reached the oracle; the world is mostly vacuous (failed sample %q)", kind, compared, variants, canonFailedSamples[kind])
		}
		for _, v := range viol {
			lines = append(lines, v.String())
			if !knownCanonGap(v) {
				t.Errorf("unexpected: %s", v)
			}
		}
		if kind == "role" && len(viol) == 0 {
			t.Errorf("the documented role case-lookup gap no longer reproduces: remove knownCanonGap")
		}
	}
	sort.Strings(lines)
	if p := os.Getenv("KEYORIX_IDENTCANON_REPORT"); p != "" {
		_ = os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	}
}

// foldLookupAdapter plants the defect the task names: a case-insensitive lookup
// in front of the unchanged case-sensitive uniqueness check of the secret kind.
type foldLookupAdapter struct {
	*canonAdapter
	known []string
}

func (f *foldLookupAdapter) Create(name string) (uint, identcanon.Outcome, error) {
	id, o, err := f.canonAdapter.Create(name)
	if o == identcanon.Created {
		f.known = append(f.known, name)
	}
	return id, o, err
}

func (f *foldLookupAdapter) Lookup(name string) (identcanon.Found, error) {
	for _, k := range f.known {
		if strings.EqualFold(k, name) {
			return f.canonAdapter.Lookup(k)
		}
	}
	return f.canonAdapter.Lookup(name)
}

// Red proof on the real core: with the planted lookup the oracle reports
// SPLIT-IDENTITY for the case variants; on the unplanted adapter (the survey
// above) it reports nothing for the secret kind.
func TestIdentCanonOracle_RealCore_PlantedFoldLookupIsReported(t *testing.T) {
	w := newCanonWorld(t)
	a := &foldLookupAdapter{canonAdapter: w.secretAdapter()}
	viol, _, _ := surveyKind(t, w, a.canonAdapter)
	if len(viol) != 0 {
		t.Fatalf("control: the unplanted secret kind reported %s", viol[0])
	}
	planted := 0
	for _, v := range identcanon.Variants(fmt.Sprintf(canonSeeds["secret"], w.next()), 255) {
		if !strings.HasPrefix(v.Class, "case-") {
			continue
		}
		base := fmt.Sprintf(canonSeeds["secret"], w.next())
		for _, c := range identcanon.Variants(base, 255) {
			if c.Class != v.Class {
				continue
			}
			got, _, err := identcanon.Check(a, base, c)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range got {
				if g.Class == identcanon.SplitIdentity {
					planted++
				}
			}
		}
	}
	if planted == 0 {
		t.Fatal("planted case-insensitive lookup over case-sensitive uniqueness was not reported")
	}
}

var (
	canonFuzzOnce  sync.Once
	canonFuzzWorld map[string]*canonWorld
	canonFuzzMu    sync.Mutex
)

// FuzzIdentCanon picks the identifier kind, the variant class and (for a
// subset of inputs) a raw variant from the input bytes and runs the oracle.
// byte 0: kind; bytes 1-2: variant index; with byte 3 odd, bytes 4.. are the
// variant itself (capped), so arbitrary spellings are tried as well as the
// generated ones. A violation outside the documented gap fails the input. The
// world of each kind is shared across inputs, so a saved crasher may depend on
// objects earlier inputs created and not reproduce on its own.
func FuzzIdentCanon(f *testing.F) {
	for k := range canonKinds {
		for _, v := range []byte{0, 3, 20, 40, 60, 90, 110} {
			f.Add([]byte{byte(k), 0, v, 0})
		}
	}
	f.Add([]byte{4, 0, 0, 1, 'D', 'b', '/', 'M', 'a', 'i', 'n', '_', 'K', 'e', 'y', '%', '2', 'F'})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 {
			return
		}
		kind := canonKinds[int(data[0])%len(canonKinds)]
		canonFuzzMu.Lock()
		defer canonFuzzMu.Unlock()
		canonFuzzOnce.Do(func() { canonFuzzWorld = map[string]*canonWorld{} })
		w := canonFuzzWorld[kind]
		if w == nil {
			w = newCanonWorld(t)
			canonFuzzWorld[kind] = w
		}
		a := w.adapter(kind)
		base := fmt.Sprintf(canonSeeds[kind], w.next())
		vs := identcanon.Variants(base, a.MaxLen())
		v := vs[(int(data[1])<<8|int(data[2]))%len(vs)]
		if data[3]&1 == 1 && len(data) > 4 {
			raw := data[4:]
			if len(raw) > 300 {
				raw = raw[:300]
			}
			v = identcanon.Variant{Class: "raw", Value: string(raw)}
		}
		viol, _, err := identcanon.Check(a, base, v)
		if err != nil {
			t.Fatalf("infrastructure error: %v", err)
		}
		for _, x := range viol {
			if !knownCanonGap(x) {
				t.Fatalf("%s", x)
			}
		}
	})
}
