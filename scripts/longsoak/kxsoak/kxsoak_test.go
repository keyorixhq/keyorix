package main

import (
	"context"
	"encoding/xml"
	"io"
	"math"
	"net"
	"strings"
	"testing"
)

func ledgerOf(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

// TestExpectations_LedgerRules checks the verify rules: an ack sets the value,
// refused changes nothing, an unknown write adds a possible value, a write
// with no result line counts as unknown, and a lost create may be absent.
func TestExpectations_LedgerRules(t *testing.T) {
	a, b, c := valueHash("a"), valueHash("b"), valueHash("c")
	led := ledgerOf(
		"1\t0\t1\tupdate\t7\t-\tintent\t"+a+"\t0\tr1",
		"2\t0\t1\tupdate\t7\t-\tack\t"+a+"\t200\tr1",
		"3\t0\t2\tupdate\t7\t-\tintent\t"+b+"\t0\tr1",
		"4\t0\t2\tupdate\t7\t-\trefused\t"+b+"\t409\tr1",
		"5\t0\t3\trotate\t7\t-\tintent\t"+c+"\t0\tr1",
		"6\t0\t3\trotate\t7\t-\tunknown\t"+c+"\t0\tr1",
		"7\t1\t1\tupdate\t8\t-\tintent\t"+b+"\t0\tr1", // generator died here
		"8\t1\t2\tcreate\t0\tsoak-x-1-2\tintent\t"+c+"\t0\tr1",
		"9\t1\t2\tcreate\t0\tsoak-x-1-2\tunknown\t"+c+"\t0\tr1",
		"10\t1\t3\tcreate\t0\tsoak-x-1-3\tintent\t"+a+"\t0\tr1",
		"11\t1\t3\tcreate\t9\tsoak-x-1-3\tack\t"+a+"\t201\tr1",
		"12\t1\t4\tdelete\t9\t-\tintent\t"+deletedMark+"\t0\tr1",
		"13\t1\t4\tdelete\t9\t-\tack\t"+deletedMark+"\t204\tr1",
	)
	ws, err := parseLedger(strings.NewReader(led))
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 7 {
		t.Fatalf("joined writes = %d, want 7", len(ws))
	}
	byID, byName := expectations([]poolSecret{{ID: 7, Value: "seed7"}, {ID: 8, Value: "seed8"}}, ws)
	want := func(e *secretExpect, allowed ...string) {
		t.Helper()
		if len(e.allowed) != len(allowed) {
			t.Fatalf("id=%d name=%s allowed %v, want %v", e.id, e.name, e.allowed, allowed)
		}
		for _, h := range allowed {
			if !e.allowed[h] {
				t.Fatalf("id=%d name=%s: %s not allowed (%v)", e.id, e.name, h, e.allowed)
			}
		}
	}
	want(byID[7], a, c)                        // ack a, refused b, unknown c
	want(byID[8], valueHash("seed8"), b)       // seed or the write in flight
	want(byName["soak-x-1-2"], deletedMark, c) // lost create: absent or whole
	want(byID[9], deletedMark)                 // created then deleted
	r := &verifyResult{}
	r.check(byID[7], c)
	r.check(byID[8], valueHash("half-written")) // a value no write produced
	if r.unknownPresent != 1 || len(r.failures) != 1 {
		t.Fatalf("present=%d failures=%v, want 1 and one failure", r.unknownPresent, r.failures)
	}
}

// TestExpectations_RestartedRunKeepsBothWrites: a generator restarted into the
// same -out directory counts lane and seq from the start again. Two runs that
// both use lane 0 / seq 1 on secret 7 are two writes; the later ack wins, and
// a server that lost it (still holding the first run's value) must fail.
func TestExpectations_RestartedRunKeepsBothWrites(t *testing.T) {
	a, b := valueHash("a"), valueHash("b")
	led := ledgerOf(
		"1\t0\t1\tupdate\t7\t-\tintent\t"+a+"\t0\trun1",
		"2\t0\t1\tupdate\t7\t-\tack\t"+a+"\t200\trun1",
		"3\t0\t1\tupdate\t7\t-\tintent\t"+b+"\t0\trun2",
		"4\t0\t1\tupdate\t7\t-\tack\t"+b+"\t200\trun2",
	)
	ws, err := parseLedger(strings.NewReader(led))
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 2 {
		t.Fatalf("joined writes = %d, want 2 (one per run)", len(ws))
	}
	byID, _ := expectations([]poolSecret{{ID: 7, Value: "seed7"}}, ws)
	if e := byID[7]; len(e.allowed) != 1 || !e.allowed[b] {
		t.Fatalf("allowed %v, want only the second run's %s", e.allowed, b)
	}
	r := &verifyResult{}
	r.check(byID[7], a) // the server lost the second run's acknowledged write
	if len(r.failures) != 1 {
		t.Fatalf("failures = %v, want one", r.failures)
	}
	r = &verifyResult{}
	r.check(byID[7], b)
	if len(r.failures) != 0 {
		t.Fatalf("the acknowledged value failed: %v", r.failures)
	}
}

func TestOLS(t *testing.T) {
	x := []float64{0, 1, 2, 3, 4, 5}
	y := []float64{10, 12, 14, 16, 18, 20}
	f := ols(x, y)
	if math.Abs(f.slope-2) > 1e-9 || f.se > 1e-9 || !f.significant() {
		t.Fatalf("exact line: %+v", f)
	}
	flat := ols(x, []float64{10, 11, 10, 11, 10, 11})
	if flat.significant() {
		t.Fatalf("alternating noise reported as growth: %+v", flat)
	}
	withGap := ols(x, []float64{10, math.NaN(), 14, 16, math.NaN(), 20})
	if math.Abs(withGap.slope-2) > 1e-9 || withGap.n != 4 {
		t.Fatalf("missing samples not skipped: %+v", withGap)
	}
}

func TestHistPercentile(t *testing.T) {
	les := []float64{0.01, 0.1, 1, math.Inf(1)}
	cum := []float64{50, 90, 100, 100}
	if p := histPercentile(les, cum, 0.5); math.Abs(p-0.01) > 1e-12 {
		t.Fatalf("p50 = %v, want 0.01", p)
	}
	if p := histPercentile(les, cum, 0.7); math.Abs(p-0.055) > 1e-12 { // halfway in (0.01,0.1]
		t.Fatalf("p70 = %v, want 0.055", p)
	}
	if p := histPercentile(les, []float64{0, 0, 0, 10}, 0.99); p != 1 {
		t.Fatalf("all above the last bound: %v, want 1 (the bound)", p)
	}
	if p := histPercentile(les, []float64{0, 0, 0, 0}, 0.5); !math.IsNaN(p) {
		t.Fatalf("empty histogram: %v, want NaN", p)
	}
}

func TestClassify(t *testing.T) {
	g := func(day, dse, mreq float64) growth {
		return growth{perDay: fit{slope: day, se: dse}, perMreq: fit{slope: mreq, se: dse}}
	}
	// light 1 rps (0.0864 M/day), heavy 50 rps (4.32 M/day)
	if c := classify([]growth{g(86.4, 1, 1000), g(4320, 10, 1000)}); c != "follows requests" {
		t.Fatalf("got %q", c)
	}
	if c := classify([]growth{g(100, 1, 1157), g(100, 1, 23)}); c != "follows time" {
		t.Fatalf("got %q", c)
	}
	if c := classify([]growth{g(1, 1, 1), g(2, 1, 1)}); c != "flat" {
		t.Fatalf("got %q", c)
	}
	// a significant fall (warm-up settling) is not growth
	if c := classify([]growth{g(-317, 76, -21400)}); c != "flat" {
		t.Fatalf("falling: got %q", c)
	}
}

func TestPlotSVG_WellFormed(t *testing.T) {
	s := plotSVG("rss <kb>", "time", true,
		[]line{{"light", []float64{1, 2, 3}, []float64{5, math.NaN(), 7}}, {"heavy", []float64{1, 2, 3}, []float64{6, 6, 6}}},
		[]mark{{x: 2, label: "checkpoint & re-walk", dash: true}})
	d := xml.NewDecoder(strings.NewReader(s))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("not well-formed XML: %v\n%s", err, s)
		}
	}
	if !strings.Contains(s, "stroke-dasharray") || !strings.Contains(s, "&lt;kb&gt;") {
		t.Fatal("re-walk mark or escaped title missing")
	}
}

func TestLongestRunFindsTheSlowTick(t *testing.T) {
	nan := math.NaN()
	// Three runs of 1 s, 4 s and 1 s, a gap, and one failed run of 2 s.
	ok := []float64{5, 6, 6, 7, nan, 8, 8}
	errs := []float64{0, 0, 0, 0, nan, 0, 1}
	dur := []float64{10, 11, 11, 15, nan, 16, 18}
	if got := longestRun(ok, errs, dur); got != 4 {
		t.Fatalf("longestRun = %v, want 4", got)
	}
	if got := longestRun([]float64{3, 3}, []float64{0, 0}, []float64{1, 1}); !math.IsNaN(got) {
		t.Fatalf("no run: longestRun = %v, want NaN", got)
	}
}

// A fixed four lanes dropped a quarter of the writes at a heavy rate whose
// writes took about 250 ms: each lane must carry at most one write a second.
func TestLaneCountKeepsUpWithWrites(t *testing.T) {
	w, total := 0, 0
	for _, k := range mix {
		total += k.weight
		if k.write {
			w += k.weight
		}
	}
	for _, rate := range []float64{1, 20, 168, 500} {
		n := laneCount(rate, 200)
		if perLane := rate * float64(w) / float64(total) / float64(n); perLane > 1 || n < 4 {
			t.Errorf("rate %v: %d lanes, %.2f writes/s per lane; want at least 4 lanes and at most 1 write/s each", rate, n, perLane)
		}
	}
	if n := laneCount(500, 10); n != 10 {
		t.Errorf("pool of 10: %d lanes, want 10 (a lane without pool secrets)", n)
	}
}

// TestWireCounts checks that the traffic counter sees every byte both ways
// and every connection it dials.
func TestWireCounts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 100)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write(buf[:40])
				}
			}()
		}
	}()
	var w wire
	for range 2 {
		c, err := w.dial(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 40)); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if in, out, n := w.in.Load(), w.out.Load(), w.conns.Load(); in != 80 || out != 200 || n != 2 {
		t.Fatalf("in=%d out=%d conns=%d, want 80 200 2", in, out, n)
	}
}
