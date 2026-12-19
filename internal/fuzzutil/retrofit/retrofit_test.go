package retrofit

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestInputTimesParsesSubtests(t *testing.T) {
	v := "--- PASS: FuzzA (0.00s)\n    --- PASS: FuzzA/seed#0 (0.02s)\n    --- PASS: FuzzA/abc123 (3.50s)\n    --- PASS: FuzzZZZRetrofit/seed#0 (0.30s)\n"
	got := InputTimes(v)
	if len(got) != 2 || got["FuzzA/abc123"] != 3500*time.Millisecond {
		t.Fatalf("got %v", got)
	}
}

func TestParseAllowRequiresReason(t *testing.T) {
	if _, err := ParseAllow("p\terrlog\tx\tharness\t\n"); err == nil {
		t.Error("a row without a reason must be rejected")
	}
	if _, err := ParseAllow("p\terrlog\tx\tbogus\twhy\n"); err == nil {
		t.Error("an unknown class must be rejected")
	}
	rows, err := ParseAllow("# c\n./p/*\terrlog\tboom\tharness\tdrives the failure path on purpose\n")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
}

func snap(pass int, heap uint64, g map[string]int, errLines ...string) Snapshot {
	return Snapshot{Pass: pass, Heap: heap, Goroutines: g, ErrN: len(errLines), ErrLines: errLines}
}

func oracles(vs []Verdict) string {
	var o []string
	for _, v := range vs {
		o = append(o, v.Oracle+":"+v.Class)
	}
	return strings.Join(o, ",")
}

// The planted shapes the retrofit exists to catch: a goroutine that outlives each pass, an
// ERROR line, a slow input, heap growth. None of them fails the original harness.
func TestJudgeFlagsPlantedShapes(t *testing.T) {
	v := "    --- PASS: FuzzA/seed#0 (0.01s)\n    --- PASS: FuzzA/seed#1 (0.01s)\n    --- PASS: FuzzA/seed#2 (0.01s)\n    --- PASS: FuzzA/slow (5.00s)\n"
	snaps := []Snapshot{
		snap(1, 1<<20, map[string]int{"a.worker": 1}),
		snap(2, 1<<20, map[string]int{"a.worker": 2}),
		snap(3, 40<<20, map[string]int{"a.worker": 3}, "2026/12/19 ERROR store write failed id=7"),
	}
	got := oracles(Judge("./p", snaps, v, 0, "", Limits{}, nil))
	for _, want := range []string{"goroutine:unclassified", "errlog:unclassified", "time:unclassified", "mem:unclassified"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	clean := []Snapshot{snap(1, 1<<20, map[string]int{"a": 1}), snap(2, 1<<20, map[string]int{"a": 1}), snap(3, 1<<20, map[string]int{"a": 1})}
	if got := Judge("./p", clean, v[:strings.Index(v, "    --- PASS: FuzzA/slow")], 0, "", Limits{}, nil); len(got) != 0 {
		t.Errorf("a steady process must be silent, got %v", got)
	}
}

func TestJudgeSwitchesAndAllowlist(t *testing.T) {
	snaps := []Snapshot{snap(1, 0, map[string]int{"a": 1}), snap(2, 0, map[string]int{"a": 2}, "ERROR boom 12")}
	if got := Judge("./p", snaps, "", 0, "errlog", Limits{}, nil); oracles(got) != "errlog:unclassified" {
		t.Errorf("only errlog is switched on, got %s", oracles(got))
	}
	rows, _ := ParseAllow("./p\terrlog\tboom\tfalse-positive\tlogged by design\n")
	got := Judge("./p", snaps, "", 0, "errlog", Limits{}, rows)
	if oracles(got) != "errlog:false-positive" || got[0].Reason == "" {
		t.Errorf("allowlisted line must carry its class and reason, got %+v", got)
	}
}

func TestJudgeRaceAndReplayFailure(t *testing.T) {
	if got := oracles(Judge("./p", nil, "WARNING: DATA RACE\n", 66, "", Limits{}, nil)); got != "race:unclassified" {
		t.Errorf("got %s", got)
	}
	if got := oracles(Judge("./p", nil, "--- FAIL: FuzzA\n", 1, "", Limits{}, nil)); got != "replay:unclassified" {
		t.Errorf("got %s", got)
	}
}

// End to end through the process-level recorder: an ERROR line on os.Stderr and a leaked
// goroutine are seen by Capture.
func TestCaptureSeesStderrAndGoroutines(t *testing.T) {
	Install()
	before := Capture()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { <-stop }()
	_, _ = os.Stderr.WriteString("2026/12/19 12:00:00 ERROR planted line for the recorder\n")
	_, _ = os.Stderr.WriteString("2026/12/19 12:00:00 INFO handler panic recovered: boom\n")
	after := Capture()
	if after.ErrN != before.ErrN+1 || after.PanicN != before.PanicN+1 {
		t.Fatalf("err %d->%d panic %d->%d", before.ErrN, after.ErrN, before.PanicN, after.PanicN)
	}
	total := func(m map[string]int) (n int) {
		for _, c := range m {
			n += c
		}
		return
	}
	if total(after.Goroutines) != total(before.Goroutines)+1 {
		t.Fatalf("goroutines %v -> %v", before.Goroutines, after.Goroutines)
	}
}

func TestPolicyComparators(t *testing.T) {
	deny := func(msg string) Exchange {
		return Exchange{Status: 403, Body: []byte(`{"error":"` + msg + `","id":7}`), HeaderKeys: []string{"Content-Type", "Date"}}
	}
	if ok, _ := SwapVerdict(deny("x")); !ok {
		t.Error("403 is a denial")
	}
	if ok, why := SwapVerdict(Exchange{Status: 200}); ok || why == "" {
		t.Error("a 200 for a lower principal must be flagged")
	}
	a, b := deny("Insufficient permissions"), deny("Insufficient permissions")
	b.Body = []byte(`{"error":"Insufficient permissions","id":99}`)
	b.HeaderKeys = []string{"Content-Type", "Date", "Content-Length"}
	if ok, why := LeakVerdict(a, b); !ok {
		t.Errorf("ids, Date and Content-Length must not count: %s", why)
	}
	nf := Exchange{Status: 404, Body: []byte(`{"error":"project not found"}`), HeaderKeys: []string{"Content-Type"}}
	if ok, _ := LeakVerdict(a, nf); ok {
		t.Error("403 vs 404 is a distinguishable pair")
	}
	diffMsg := deny("secret not found in project")
	if ok, _ := LeakVerdict(a, diffMsg); ok {
		t.Error("same status, different message must still differ")
	}
	ms := func(v ...int) (o []time.Duration) {
		for _, x := range v {
			o = append(o, time.Duration(x)*time.Millisecond)
		}
		return
	}
	if !TimingClass(ms(1, 2, 3), ms(2, 3, 4), 5, 5*time.Millisecond) || TimingClass(ms(10, 11, 12), ms(100, 110, 120), 5, 5*time.Millisecond) {
		t.Error("timing class")
	}
}

// The shipped allowlist parses (every row has a class and a reason) and the target list
// names at least 20 existing packages of the main module.
func TestShippedAllowlistAndTargets(t *testing.T) {
	root := "../../.."
	b, err := os.ReadFile(root + "/scripts/fuzz/oracle-retrofit.allow.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAllow(string(b)); err != nil {
		t.Fatal(err)
	}
	tb, err := os.ReadFile(root + "/scripts/fuzz/oracle-retrofit.targets")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for ln := range strings.SplitSeq(string(tb), "\n") {
		if ln = strings.TrimSpace(ln); ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		n++
		if st, err := os.Stat(root + "/" + ln); err != nil || !st.IsDir() {
			t.Errorf("target %s is not a package directory", ln)
		}
	}
	if n < 20 {
		t.Errorf("%d targets, want at least 20", n)
	}
}
