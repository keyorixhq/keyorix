package privateca

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

// These tests use only what main already had (Open, Source.RenewIfDue, the
// memStore row), so they are a behavioural red proof against main, not only a
// compile failure.

const (
	noticeMark   = "WARNING: the private CA expires on "
	noticeWithin = 180 * 24 * time.Hour
)

// caEndOf is the CA's end from the stored active row: the earlier of the
// root's and the issuer's NotAfter.
func caEndOf(t *testing.T, e *env, _ *Opened) time.Time {
	t.Helper()
	r, err := e.store.Load(context.Background(), ActiveID)
	if err != nil || r == nil {
		t.Fatalf("active row: %v", err)
	}
	root, err := x509.ParseCertificate(r.RootCertDER)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := x509.ParseCertificate(r.IssuerCertDER)
	if err != nil {
		t.Fatal(err)
	}
	if iss.NotAfter.Before(root.NotAfter) {
		return iss.NotAfter.UTC()
	}
	return root.NotAfter.UTC()
}

// TestSource_ExpiryNoticeFrom180Days: the running server logs the expiry
// notice from 180 days before the CA's end, not earlier, at most once a day,
// with the date.
func TestSource_ExpiryNoticeFrom180Days(t *testing.T) {
	e := newEnv(t)
	o := mustOpen(t, e)
	s, caEnd := o.Source, caEndOf(t, e, o)
	ctx := context.Background()
	if strings.Contains(e.logs.String(), noticeMark) {
		t.Fatalf("expiry notice logged for a new CA:\n%s", e.logs.String())
	}
	e.clock.Set(caEnd.Add(-noticeWithin - time.Hour))
	_ = s.RenewIfDue(ctx)
	if strings.Contains(e.logs.String(), noticeMark) {
		t.Fatalf("expiry notice logged more than 180 days ahead:\n%s", e.logs.String())
	}
	e.clock.Advance(2 * time.Hour) // 180 days minus one hour
	_ = s.RenewIfDue(ctx)
	logs := e.logs.String()
	if n := strings.Count(logs, noticeMark); n != 1 {
		t.Fatalf("expiry notice logged %d times inside 180 days, want once:\n%s", n, logs)
	}
	if want := noticeMark + caEnd.UTC().Format(time.RFC3339) + " (180 days left)"; !strings.Contains(logs, want) {
		t.Fatalf("expiry notice without the date or days left, want %q in:\n%s", want, logs)
	}
	for range 23 {
		e.clock.Advance(time.Hour)
		_ = s.RenewIfDue(ctx)
	}
	if n := strings.Count(e.logs.String(), noticeMark); n != 1 {
		t.Fatalf("expiry notice logged %d times within a day, want once", n)
	}
	e.clock.Advance(time.Hour)
	_ = s.RenewIfDue(ctx)
	if n := strings.Count(e.logs.String(), noticeMark); n != 2 {
		t.Fatalf("expiry notice logged %d times after a day, want twice", n)
	}
}

// TestOpen_ExpiryNoticeAtStart: a start inside the 180 days logs the notice at
// once, not only at the first tick.
func TestOpen_ExpiryNoticeAtStart(t *testing.T) {
	e := newEnv(t)
	end := caEndOf(t, e, mustOpen(t, e))
	e.clock.Set(end.Add(-10 * 24 * time.Hour))
	before := strings.Count(e.logs.String(), noticeMark)
	mustOpen(t, e)
	if n := strings.Count(e.logs.String(), noticeMark) - before; n != 1 {
		t.Fatalf("expiry notice logged %d times at a start 10 days before the end, want once:\n%s", n, e.logs.String())
	}
	if !strings.Contains(e.logs.String(), "(10 days left)") {
		t.Fatalf("notice without days left:\n%s", e.logs.String())
	}
}

// TestOpen_ExpiredCARefusalNamesTheDate: at and after the CA's end the server
// refuses to start, and the refusal says the CA expired and when. At the end
// instant itself the issuer still verifies but cannot issue a leaf, so both
// refusal paths are covered.
func TestOpen_ExpiredCARefusalNamesTheDate(t *testing.T) {
	e := newEnv(t)
	end := caEndOf(t, e, mustOpen(t, e))
	want := "the private CA expired on " + end.UTC().Format(time.RFC3339)
	for _, at := range []time.Duration{0, time.Second, 24 * time.Hour} {
		e.clock.Set(end.Add(at))
		cfg, _ := testCfg(t)
		_, err := Open(context.Background(), cfg, e.deps())
		if err == nil {
			t.Fatalf("end%+v: an expired CA started", at)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("end%+v: refusal %q, want it to contain %q", at, err, want)
		}
	}
	e.clock.Set(end.Add(-time.Second))
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatalf("a CA one second before its end refused: %v", err)
	}
}
