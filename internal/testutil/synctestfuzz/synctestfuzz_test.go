package synctestfuzz

import (
	"slices"
	"sync"
	"testing"
	"time"
)

var testAdvances = []time.Duration{0, time.Second, time.Hour}

func TestDecodeIsDeterministicAndBounded(t *testing.T) {
	data := []byte{7, 1, 4, 2, 200, 1, 9, 9} // two whole steps and a partial one
	got := Decode(data, 3, 10, testAdvances)
	want := []Step{{Op: 1, Arg: 1, Advance: time.Second}, {Op: 2, Arg: 200, Advance: time.Second}}
	if !slices.Equal(got, want) {
		t.Fatalf("Decode = %+v, want %+v", got, want)
	}
	if again := Decode(data, 3, 10, testAdvances); !slices.Equal(again, got) {
		t.Fatalf("Decode is not deterministic: %+v then %+v", got, again)
	}
	if n := len(Decode(make([]byte, 300), 3, 5, testAdvances)); n != 5 {
		t.Fatalf("Decode returned %d steps, want the maxSteps cap of 5", n)
	}
	if n := len(Decode(nil, 3, 5, testAdvances)); n != 0 {
		t.Fatalf("Decode(nil) returned %d steps, want 0", n)
	}
}

func TestSeedRoundTripsThroughDecode(t *testing.T) {
	data := Seed([3]byte{0, 9, 2}, [3]byte{2, 0, 1})
	got := Decode(data, 3, 10, testAdvances)
	want := []Step{{Op: 0, Arg: 9, Advance: time.Hour}, {Op: 2, Arg: 0, Advance: time.Second}}
	if !slices.Equal(got, want) {
		t.Fatalf("Decode(Seed(...)) = %+v, want %+v", got, want)
	}
}

func TestDecodePanicsOnEmptyAdvanceTable(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Decode with no advances did not panic")
		}
	}()
	Decode([]byte{1, 2, 3}, 1, 1, nil)
}

// TestRunAdvancesVirtualTimeExactly: inside Run the clock is the bubble's, so
// a long sleep costs no real time and lands exactly.
func TestRunAdvancesVirtualTimeExactly(t *testing.T) {
	realStart := time.Now()
	Run(t, func(t *testing.T) {
		start := time.Now()
		time.Sleep(72 * time.Hour)
		if got := time.Since(start); got != 72*time.Hour {
			t.Fatalf("virtual elapsed %v, want exactly 72h", got)
		}
	})
	if elapsed := time.Since(realStart); elapsed > 10*time.Second {
		t.Fatalf("a 72h virtual sleep took %v of real time", elapsed)
	}
}

// The three tests below are the watchdog's and the bubble's red cases: each
// child plants one defect and must fail the way the harnesses rely on.

func TestRunReportsMutexHangAsCrash(t *testing.T) {
	const name = "TestRunReportsMutexHangAsCrash"
	if IsChild(name) {
		Run(t, func(*testing.T) {
			var mu sync.Mutex
			waiters := 0
			mu.Lock()
			go func() {
				mu.Lock() // not durably blocking: the clock stops, nobody wakes
				waiters++
				mu.Unlock()
			}()
			time.Sleep(time.Second) // never returns: the other goroutine is not durably blocked
			mu.Unlock()
		})
		return
	}
	RequireChildFailure(t, name, []string{HangMarker, "sync.(*Mutex).Lock"}, HangBudgetEnv+"=1s")
}

func TestRunFailsOnDeadlock(t *testing.T) {
	const name = "TestRunFailsOnDeadlock"
	if IsChild(name) {
		Run(t, func(*testing.T) {
			ch := make(chan int)
			<-ch
		})
		return
	}
	RequireChildFailure(t, name, []string{"deadlock: all goroutines in bubble are blocked"})
}

func TestRunFailsOnLeakedGoroutine(t *testing.T) {
	const name = "TestRunFailsOnLeakedGoroutine"
	if IsChild(name) {
		Run(t, func(*testing.T) {
			ch := make(chan int)
			go func() { <-ch }()
		})
		return
	}
	RequireChildFailure(t, name, []string{"main bubble goroutine has exited but blocked goroutines remain"})
}

func TestRunPassesCleanBubble(t *testing.T) {
	Run(t, func(*testing.T) {
		done := make(chan struct{})
		go func() {
			time.Sleep(time.Minute)
			close(done)
		}()
		<-done
	})
}
