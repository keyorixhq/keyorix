package tlsreload

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// refuseSerials is a Validate hook that refuses the listed serial numbers.
func refuseSerials(bad ...int64) func(*tls.Certificate) error {
	return func(c *tls.Certificate) error {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return err
		}
		for _, b := range bad {
			if leaf.SerialNumber.Int64() == b {
				return fmt.Errorf("serial %d refused", b)
			}
		}
		return nil
	}
}

// recorder counts the notifications a Reloader makes.
type recorder struct {
	mu       sync.Mutex
	accepted []int64
	rejected []error
}

func (rec *recorder) options(validate func(*tls.Certificate) error) Options {
	return Options{
		Validate: validate,
		OnAccept: func(c *tls.Certificate) {
			leaf, _ := x509.ParseCertificate(c.Certificate[0])
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.accepted = append(rec.accepted, leaf.SerialNumber.Int64())
		},
		OnReject: func(err error) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.rejected = append(rec.rejected, err)
		},
	}
}

func (rec *recorder) counts() (accepted, rejected int) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return len(rec.accepted), len(rec.rejected)
}

// TestNewWithOptions_ValidateRefusesAtStart: a pair the hook refuses stops the
// server at start, and the hook's reason is in the error.
func TestNewWithOptions_ValidateRefusesAtStart(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 7)
	_, err := NewWithOptions(certFile, keyFile, Options{Validate: refuseSerials(7)})
	if err == nil {
		t.Fatal("NewWithOptions accepted a pair its Validate hook refuses")
	}
	if got := err.Error(); got != "serial 7 refused" {
		t.Fatalf("error %q, want the hook's own reason unchanged", got)
	}
}

// TestReloaderValidate_RefusedRotationKeepsPrevious: a rotated pair that loads but
// that the hook refuses is never served; the previous pair stays, OnReject is
// called once for that content however many checks see it, OnAccept never.
func TestReloaderValidate_RefusedRotationKeepsPrevious(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	rec := &recorder{}
	r, err := NewWithOptions(certFile, keyFile, rec.options(refuseSerials(2, 3)))
	if err != nil {
		t.Fatal(err)
	}
	writePair(t, certFile, keyFile, 2)
	for i := range 3 {
		if got := servedSerial(t, r); got != 1 {
			t.Fatalf("check %d after a refused rotation: serial %d, want the previous pair (1)", i, got)
		}
	}
	if a, rj := rec.counts(); a != 0 || rj != 1 {
		t.Fatalf("OnAccept %d times, OnReject %d times; want 0 and exactly 1 for one refused content", a, rj)
	}
	if rec.rejected[0].Error() != "serial 2 refused" {
		t.Fatalf("OnReject got %q, want the hook's reason", rec.rejected[0])
	}

	// A second, different refused pair is a new rejection.
	writePair(t, certFile, keyFile, 3)
	if got := servedSerial(t, r); got != 1 {
		t.Fatalf("after a second refused rotation: serial %d, want 1", got)
	}
	if a, rj := rec.counts(); a != 0 || rj != 2 {
		t.Fatalf("OnAccept %d, OnReject %d; want 0 and 2 for two refused contents", a, rj)
	}
}

// TestReloaderValidate_AcceptedRotationNotifiesOnce: an accepted rotation is
// served and reported once; an unchanged pair is not reported again.
func TestReloaderValidate_AcceptedRotationNotifiesOnce(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	rec := &recorder{}
	r, err := NewWithOptions(certFile, keyFile, rec.options(refuseSerials(99)))
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := rec.counts(); a != 0 {
		t.Fatalf("OnAccept called %d times at start; it reports rotations only", a)
	}
	writePair(t, certFile, keyFile, 2)
	for range 3 {
		if got := servedSerial(t, r); got != 2 {
			t.Fatalf("serial %d, want 2", got)
		}
	}
	if a, rj := rec.counts(); a != 1 || rj != 0 || rec.accepted[0] != 2 {
		t.Fatalf("OnAccept %v, OnReject %d; want [2] and 0", rec.accepted, rj)
	}
}

// TestReloaderValidate_RefusedContentIsRecheckedEveryInterval: a refusal can
// depend on time (a certificate not yet valid), so the same refused content is
// validated again on each check and served once the hook accepts it.
func TestReloaderValidate_RefusedContentIsRecheckedEveryInterval(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	var refuse atomic.Bool
	refuse.Store(true)
	hook := func(c *tls.Certificate) error {
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if leaf.SerialNumber.Int64() == 2 && refuse.Load() {
			return errors.New("not yet valid")
		}
		return nil
	}
	rec := &recorder{}
	r, err := NewWithOptions(certFile, keyFile, rec.options(hook))
	if err != nil {
		t.Fatal(err)
	}
	writePair(t, certFile, keyFile, 2)
	if got := servedSerial(t, r); got != 1 {
		t.Fatalf("serial %d while refused, want 1", got)
	}
	refuse.Store(false)
	if got := servedSerial(t, r); got != 2 {
		t.Fatalf("serial %d after the hook accepts the same content, want 2", got)
	}
	if a, rj := rec.counts(); a != 1 || rj != 1 {
		t.Fatalf("OnAccept %d, OnReject %d; want 1 and 1", a, rj)
	}
}

// TestReloaderValidate_UnloadableRotationIsRejected: a pair that does not load
// at all (key mismatch, truncated file) is reported through OnReject too, and
// the hook is not called on it.
func TestReloaderValidate_UnloadableRotationIsRejected(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	rec := &recorder{}
	var hookCalls atomic.Int32
	r, err := NewWithOptions(certFile, keyFile, rec.options(func(*tls.Certificate) error { hookCalls.Add(1); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	hookCalls.Store(0)
	// Another pair's certificate with the old key: does not load.
	other := t.TempDir()
	writePair(t, filepath.Join(other, "c"), filepath.Join(other, "k"), 2)
	b, err := os.ReadFile(filepath.Join(other, "c"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(certFile, future, future)
	if got := servedSerial(t, r); got != 1 {
		t.Fatalf("serial %d after a mismatched rotation, want 1", got)
	}
	if a, rj := rec.counts(); a != 0 || rj != 1 {
		t.Fatalf("OnAccept %d, OnReject %d; want 0 and 1", a, rj)
	}
	if n := hookCalls.Load(); n != 0 {
		t.Fatalf("Validate was called %d times on a pair that does not load", n)
	}
}

// TestReloaderValidate_CallbacksRunWithoutTheLock: a callback that does a
// handshake itself (an audit sink that is slow, or re-enters) must not deadlock
// the listener: notifications are made after the reloader's lock is released.
func TestReloaderValidate_CallbacksRunWithoutTheLock(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	var r *Reloader
	reentered := make(chan struct{}, 4)
	o := Options{
		Validate: refuseSerials(2),
		OnReject: func(error) {
			_, _ = r.GetCertificate(&tls.ClientHelloInfo{})
			reentered <- struct{}{}
		},
		OnAccept: func(*tls.Certificate) {
			_, _ = r.GetCertificate(&tls.ClientHelloInfo{})
			reentered <- struct{}{}
		},
	}
	var err error
	if r, err = NewWithOptions(certFile, keyFile, o); err != nil {
		t.Fatal(err)
	}
	for _, serial := range []int64{2, 3} {
		writePair(t, certFile, keyFile, serial)
		done := make(chan struct{})
		go func() { _, _ = r.GetCertificate(&tls.ClientHelloInfo{}); close(done) }()
		select {
		case <-reentered:
		case <-time.After(10 * time.Second):
			t.Fatalf("serial %d: callback re-entering GetCertificate deadlocked", serial)
		}
		<-done
	}
}

// TestReloaderValidate_ConcurrentHandshakesNeverSeeRefusedPair: under concurrent
// handshakes (run with -race) while refused and accepted pairs alternate on disk,
// no caller is ever handed a pair the hook refused.
func TestReloaderValidate_ConcurrentHandshakesNeverSeeRefusedPair(t *testing.T) {
	withCheckInterval(t, 0)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile, 1)
	r, err := NewWithOptions(certFile, keyFile, Options{Validate: refuseSerials(2, 4, 6)})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var bad atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := r.GetCertificate(&tls.ClientHelloInfo{})
				if err != nil || c == nil {
					bad.Store(-1)
					continue
				}
				leaf, err := x509.ParseCertificate(c.Certificate[0])
				if err != nil {
					bad.Store(-1)
					continue
				}
				if s := leaf.SerialNumber.Int64(); s%2 == 0 {
					bad.Store(s)
				}
			}
		})
	}
	for serial := int64(2); serial <= 7; serial++ {
		writePair(t, certFile, keyFile, serial)
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if b := bad.Load(); b != 0 {
		t.Fatalf("a handshake was handed a refused or empty pair (serial %d)", b)
	}
}
