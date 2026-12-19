package libconformance

import "testing"

// The goroutine-leak arm of pkcs7CostEnv.measure must charge exactly the goroutines the
// measured call started, whatever other goroutines in the process do during the window. The
// merge queue saw the planted leak cancelled to 0 by an unrelated goroutine that exited while
// the call ran (a process-wide runtime.NumGoroutine delta); these two tests create that
// interference deliberately, in both directions.

// TestPKCS7CostMeasure_LeakChargedWhenBystanderExits: the call leaks one goroutine while an
// unrelated goroutine that existed before the call exits. The leak must still be charged.
func TestPKCS7CostMeasure_LeakChargedWhenBystanderExits(t *testing.T) {
	env := newPKCS7CostEnv(t)
	leakStop := make(chan struct{})
	t.Cleanup(func() { close(leakStop) })
	bystanderStop := make(chan struct{})
	bystanderDone := make(chan struct{})
	go func() {
		<-bystanderStop
		close(bystanderDone)
	}()
	_, leaked := env.measure(nil, func([]byte) {
		go func() { <-leakStop }()
		close(bystanderStop)
		<-bystanderDone
	})
	if leaked != 1 {
		t.Fatalf("leaked=%d, want 1: the planted leak was not charged because an unrelated goroutine exited during the window", leaked)
	}
}

// TestPKCS7CostMeasure_BystanderStartedDuringCallNotCharged: the call leaks nothing while an
// unrelated, already running goroutine starts long-lived ones during the window. Nothing may
// be charged to the call. Several are started so that other goroutines of the process exiting
// in the same window cannot hide the effect on a process-wide count.
func TestPKCS7CostMeasure_BystanderStartedDuringCallNotCharged(t *testing.T) {
	env := newPKCS7CostEnv(t)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	spawn := make(chan struct{})
	spawned := make(chan struct{})
	go func() {
		<-spawn
		for range 8 {
			go func() { <-stop }()
		}
		close(spawned)
		<-stop
	}()
	_, leaked := env.measure(nil, func([]byte) {
		close(spawn)
		<-spawned
	})
	if leaked != 0 {
		t.Fatalf("leaked=%d, want 0: a goroutine started by someone else during the window was charged to the call", leaked)
	}
}
