// keymanager_kek_lock_split_test.go — the failure half of the #4376 lock split.
//
// keymanager_state_test.go and keymanager_slow_disk_sync_test.go prove that a
// KEK rotation or DEK re-wrap that SUCCEEDS never blocks a reader and publishes
// whole generations. This file covers the rotation that FAILS midway, at every
// durable-I/O seam of both operations, while readers run:
//
//   - readers are not blocked while the failing seam is stalled;
//   - readers only ever see the old generation, during and after the failure
//     (a failed rotation publishes nothing);
//   - the live keys are left intact (the superseded-key wipe runs only after a
//     successful publish, never on the error path);
//   - the failed rotation releases rotateMu and the DEK flock: a retry runs to
//     completion, and after a clean abort (nothing applied on disk) it succeeds
//     and a fresh key manager reopens the same DEK under the new KEK.
package encryption

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

const (
	// failMidwayReaderBound is how long one round of every getter may take
	// while the failing seam is stalled. The stall itself is unbounded (it
	// waits for the test to release it), so a reader that waits on a lock the
	// rotation holds never returns within the bound.
	failMidwayReaderBound = 2 * time.Second
	// failMidwayDoneBound bounds the rotation's return after release, and the
	// retry's return: a hang here means a lock was not released.
	failMidwayDoneBound = 30 * time.Second
	// failMidwayMinReads is how many reads the concurrent readers must make
	// while the seam is stalled before the test lets it fail.
	failMidwayMinReads = 100
)

var errInjectedMidway = errors.New("injected failure midway through the rotation")

// keySnap is a copy of everything the key-manager getters return.
type keySnap struct {
	dek, esk, ack, bmk       []byte
	ver, eskID, ackID, bmkID string
}

func snapKeys(km *KeyManager) keySnap {
	var s keySnap
	s.dek = km.GetDEK()
	s.ver = km.GetKeyVersion()
	s.esk, s.eskID, _ = km.GetEvidenceSignKey()
	s.ack, s.ackID, _ = km.GetAuditCheckpointKey()
	s.bmk, s.bmkID, _ = km.GetBackupManifestKey()
	return s
}

// diff names the first field in which got differs from want, or "".
func (want keySnap) diff(got keySnap) string {
	for _, f := range []struct {
		name string
		a, b []byte
	}{{"DEK", want.dek, got.dek}, {"evidence-signing key", want.esk, got.esk},
		{"audit-checkpoint key", want.ack, got.ack}, {"backup-manifest key", want.bmk, got.bmk}} {
		if !bytes.Equal(f.a, f.b) {
			return f.name + " bytes changed"
		}
	}
	for _, f := range [][3]string{{"key version", want.ver, got.ver}, {"evidence-signing key ID", want.eskID, got.eskID},
		{"audit-checkpoint key ID", want.ackID, got.ackID}, {"backup-manifest key ID", want.bmkID, got.bmkID}} {
		if f[1] != f[2] {
			return fmt.Sprintf("%s %q -> %q", f[0], f[1], f[2])
		}
	}
	return ""
}

// armStallThenFail makes the first call at seam close reached, wait for
// release, and then fail with errInjectedMidway without performing the real
// operation. Every other seam and call runs for real. Not for parallel use
// (fileFaultHook is a package global).
func armStallThenFail(seam string, reached, release chan struct{}) (restore func()) {
	prev := fileFaultHook
	var fired atomic.Bool
	fileFaultHook = func(s string) *fileFault {
		if s != seam || !fired.CompareAndSwap(false, true) {
			return nil
		}
		close(reached)
		<-release
		return &fileFault{kind: faultCleanError, err: errInjectedMidway}
	}
	return func() { fileFaultHook = prev }
}

// failMidwayCase is one operation failing at one seam. applied reports that
// the seam runs after the active dek.key was replaced, so a retry from the old
// state is refused (stale on-disk DEK) instead of succeeding.
type failMidwayCase struct {
	seam    string
	applied bool
}

// TestKEKLockSplit_FailedKEKRotationMidway_ReadersKeepOldKeysUnblocked fails a
// KEK passphrase rotation at each of its durable-I/O seams, stalled while
// readers run.
func TestKEKLockSplit_FailedKEKRotationMidway_ReadersKeepOldKeysUnblocked(t *testing.T) {
	const oldPass, newPass = "fail-midway-old", "fail-midway-new"
	for _, tc := range []failMidwayCase{
		{seam: "kek:write-salt-pending"},
		{seam: "kek:write-dek-pending"},
		{seam: "kek:rename-dek"},
		{seam: "kek:syncdir-dek", applied: true},
	} {
		t.Run(tc.seam, func(t *testing.T) {
			dir := t.TempDir()
			km := NewKeyManager(dir, "dek.key", "kek.salt")
			if err := km.Initialize(oldPass); err != nil {
				t.Fatalf("Initialize: %v", err)
			}
			old := runFailMidway(t, km, tc, func() error { return km.RotateKEKPassphrase(oldPass, newPass) })
			if tc.applied {
				return
			}
			reopened := NewKeyManager(dir, "dek.key", "kek.salt")
			if err := reopened.Initialize(newPass); err != nil {
				t.Fatalf("RECOVERY: reopen under the new passphrase after the retry: %v", err)
			}
			if !bytes.Equal(reopened.GetDEK(), old.dek) {
				t.Fatal("RECOVERY: the reopened DEK differs from the one before the failed rotation")
			}
		})
	}
}

// TestKEKLockSplit_FailedRewrapMidway_ReadersKeepOldKeysUnblocked fails a DEK
// re-wrap (migrate-provider) at each of its durable-I/O seams, stalled while
// readers run.
func TestKEKLockSplit_FailedRewrapMidway_ReadersKeepOldKeysUnblocked(t *testing.T) {
	for _, tc := range []failMidwayCase{
		{seam: "rewrap:write-dek-pending"},
		{seam: "rewrap:rename-dek"},
		{seam: "rewrap:syncdir", applied: true},
	} {
		t.Run(tc.seam, func(t *testing.T) {
			dir := t.TempDir()
			oldKEK, newKEK := filepath.Join(dir, "kek-old.hex"), filepath.Join(dir, "kek-new.hex")
			writeHexKEK(t, oldKEK)
			writeHexKEK(t, newKEK)
			km := NewKeyManager(dir, "dek.key", "kek.salt")
			km.SetKeyProvider(crypto.NewFileKeyProvider(oldKEK))
			if err := km.Initialize(""); err != nil {
				t.Fatalf("Initialize: %v", err)
			}
			old := runFailMidway(t, km, tc, func() error { return km.RewrapDEK(crypto.NewFileKeyProvider(newKEK)) })
			if tc.applied {
				return
			}
			reopened := NewKeyManager(dir, "dek.key", "kek.salt")
			reopened.SetKeyProvider(crypto.NewFileKeyProvider(newKEK))
			if err := reopened.Initialize(""); err != nil {
				t.Fatalf("RECOVERY: reopen under the new provider after the retry: %v", err)
			}
			if !bytes.Equal(reopened.GetDEK(), old.dek) {
				t.Fatal("RECOVERY: the reopened DEK differs from the one before the failed re-wrap")
			}
		})
	}
}

// runFailMidway runs rotate with tc.seam stalled and then failing, checks the
// readers during and after, retries rotate once with no fault, and returns the
// keys from before the failed attempt.
func runFailMidway(t *testing.T, km *KeyManager, tc failMidwayCase, rotate func() error) keySnap {
	t.Helper()
	old := snapKeys(km)

	reached, release := make(chan struct{}), make(chan struct{})
	restore := armStallThenFail(tc.seam, reached, release)
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	// A red run leaves readers parked on a lock the stalled rotation holds:
	// release it on the way out so they and the rotation can finish.
	t.Cleanup(func() { releaseFn(); restore() })

	done := make(chan error, 1)
	go func() { done <- rotate() }()
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("HARNESS: the operation returned (err=%v) without reaching seam %q", err, tc.seam)
	case <-time.After(failMidwayDoneBound):
		t.Fatalf("HARNESS: the operation never reached seam %q", tc.seam)
	}

	// Readers that run from the stall to after the failed operation returned.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var reads atomic.Int64
	var tornMu sync.Mutex
	var torn []string
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if d := old.diff(snapKeys(km)); d != "" {
					tornMu.Lock()
					torn = append(torn, d)
					tornMu.Unlock()
				}
				reads.Add(1)
			}
		})
	}

	// One timed round of every getter while the seam is stalled.
	probe := make(chan keySnap, 1)
	go func() { probe <- snapKeys(km) }()
	select {
	case got := <-probe:
		if d := old.diff(got); d != "" {
			t.Errorf("a reader saw new keys while the operation was stalled at %q: %s", tc.seam, d)
		}
	case <-time.After(failMidwayReaderBound):
		t.Fatalf("a reader blocked for over %v while the operation was stalled at %q — "+
			"a lock readers take is held across the rotation's disk I/O", failMidwayReaderBound, tc.seam)
	}
	// Keep the seam stalled until the concurrent readers have overlapped it.
	for deadline := time.Now().Add(failMidwayReaderBound); reads.Load() < failMidwayMinReads; {
		if time.Now().After(deadline) {
			t.Fatalf("the concurrent readers made %d reads in %v while the operation was stalled at %q, want %d",
				reads.Load(), failMidwayReaderBound, tc.seam, failMidwayMinReads)
		}
		runtime.Gosched()
	}

	releaseFn()
	var rotErr error
	select {
	case rotErr = <-done:
	case <-time.After(failMidwayDoneBound):
		t.Fatalf("the operation did not return within %v after the fault at %q", failMidwayDoneBound, tc.seam)
	}
	restore()
	close(stop)
	wg.Wait()

	if !errors.Is(rotErr, errInjectedMidway) {
		t.Fatalf("operation failing at %q returned %v, want the injected fault", tc.seam, rotErr)
	}
	if len(torn) > 0 {
		t.Fatalf("%d reads saw something other than the old keys across the failed operation, first: %s", len(torn), torn[0])
	}
	if d := old.diff(snapKeys(km)); d != "" {
		t.Fatalf("after the operation failed at %q the live keys changed (published or wiped): %s", tc.seam, d)
	}

	// rotateMu and the DEK flock were released on the error path.
	retry := make(chan error, 1)
	go func() { retry <- rotate() }()
	select {
	case err := <-retry:
		switch {
		case !tc.applied && err != nil:
			t.Fatalf("retry after a clean abort at %q: %v", tc.seam, err)
		case tc.applied && err == nil:
			t.Fatalf("retry after the active DEK was replaced at %q succeeded from the stale in-memory snapshot", tc.seam)
		}
	case <-time.After(failMidwayDoneBound):
		t.Fatalf("retry after the failure at %q did not return within %v — rotateMu or the DEK flock was not released",
			tc.seam, failMidwayDoneBound)
	}
	return old
}
