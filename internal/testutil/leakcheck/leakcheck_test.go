package leakcheck

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// leakOne parks a goroutine on a send to a channel nothing references: the
// shape the goroutineleak profile proves unreachable.
//
//go:noinline
func leakOne() {
	ch := make(chan int)
	go func() { ch <- 1 }()
}

func TestParseAllowlist(t *testing.T) {
	got, err := ParseAllowlist("# c\n\nfoo.Bar\twhy\n")
	if err != nil || len(got) != 1 || got[0].Substr != "foo.Bar" || got[0].Reason != "why" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"foo.Bar\n", "foo.Bar\t \n", "\treason\n"} {
		if _, err := ParseAllowlist(bad); err == nil {
			t.Errorf("%q: want an error (entry without substring or reason)", bad)
		}
	}
}

func TestShippedAllowlistHasReasons(t *testing.T) {
	es, err := LoadAllowlist()
	if err != nil {
		t.Fatal(err)
	}
	if len(es) == 0 {
		t.Fatal("shipped allowlist is empty")
	}
}

func TestParseLeakProfile(t *testing.T) {
	in := "goroutineleak profile: total 3\n2 @ 0x1 0x2\n#\t0x1\tpkg.f+0x27\tpkg/f.go:17\n#\t0x2\tpkg.g+0x1\tpkg/g.go:3\n\n1 @ 0x9\n#\t0x9\tother.h+0x1\tother/h.go:1\n"
	gs := ParseLeakProfile(in)
	if len(gs) != 2 || gs[0].Count != 2 || gs[1].Count != 1 || !strings.Contains(gs[0].Stack, "pkg/g.go:3") {
		t.Fatalf("got %+v", gs)
	}
}

// TestFindReportsLeakNotSlowOrHeld is the detector's red/green: an unreachable
// blocked sender is reported; a goroutine that is merely sleeping, and one
// blocked on a channel the test still holds, are not.
func TestFindReportsLeakNotSlowOrHeld(t *testing.T) {
	if runtime.Version() < "go1.27" {
		t.Skip("goroutineleak profile needs Go 1.27")
	}
	held := make(chan int)
	slow := make(chan struct{})
	go func() { <-held }()
	go func() { time.Sleep(2 * time.Second); close(slow) }()
	leakOne()

	groups, _ := Find(nil, 2*time.Second, false)
	var found bool
	for _, g := range groups {
		if strings.Contains(g.Stack, "leakOne") {
			found = true
		} else {
			t.Errorf("unexpected stack reported (held or slow goroutine?):\n%s", g.Stack)
		}
	}
	if !found {
		t.Fatalf("leaked goroutine not reported; groups=%+v", groups)
	}

	// Allowlisting the leaking function hides it.
	groups, _ = Find([]Entry{{"leakcheck.leakOne", "test"}}, 1*time.Second, false)
	if len(groups) != 0 {
		t.Fatalf("allowlisted leak still reported: %+v", groups)
	}
	held <- 1
	<-slow
}
