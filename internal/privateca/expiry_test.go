package privateca

import (
	"context"
	"strings"
	"testing"
	"time"
)

const noticeMark = "WARNING: the private CA expires on "

// TestExpiryNotice_Thresholds: nothing while more than 180 days remain; from
// 180 days the notice names the date and the days left (rounded up); from the
// end itself it says the CA expired, with the date.
func TestExpiryNotice_Thresholds(t *testing.T) {
	end := time.Date(2031, 12, 26, 10, 0, 0, 0, time.UTC)
	date := "2031-12-26T10:00:00Z"
	for _, tc := range []struct {
		name string
		now  time.Time
		want string // "" = no notice
	}{
		{"181 days", end.Add(-181 * 24 * time.Hour), ""},
		{"180 days and a second", end.Add(-ExpiryNoticeWithin - time.Second), ""},
		{"exactly 180 days", end.Add(-ExpiryNoticeWithin), "expires on " + date + " (180 days left)"},
		{"90 days", end.Add(-90 * 24 * time.Hour), "expires on " + date + " (90 days left)"},
		{"one hour", end.Add(-time.Hour), "expires on " + date + " (1 days left)"},
		{"the end", end, "expired on " + date},
		{"after the end", end.Add(24 * time.Hour), "expired on " + date},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ExpiryNotice(end, tc.now)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("notice %q, want none", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) || !strings.Contains(got, "admin tls rotate-ca") {
				t.Fatalf("notice %q, want it to contain %q and the rotate-ca command", got, tc.want)
			}
		})
	}
}

// TestCAEnd_IsTheEarlierOfRootAndIssuer: a CA ends when its issuer or its root
// ends, whichever is first.
func TestCAEnd_IsTheEarlierOfRootAndIssuer(t *testing.T) {
	e := newEnv(t)
	o := mustOpen(t, e)
	r, _ := e.store.Load(context.Background(), ActiveID)
	end, err := CAEnd(r.RootCertDER, r.IssuerCertDER)
	if err != nil {
		t.Fatal(err)
	}
	if want := minTime(o.Source.issuerNotAfter, o.Status.RootNotAfter).UTC(); !end.Equal(want) {
		t.Fatalf("CAEnd %s, want %s", end, want)
	}
	if !end.Equal(o.Source.caEnd) {
		t.Fatalf("source CA end %s, want %s", o.Source.caEnd, end)
	}
	if _, err := CAEnd([]byte("x"), r.IssuerCertDER); err == nil {
		t.Fatal("damaged root accepted")
	}
	if _, err := CAEnd(r.RootCertDER, []byte("x")); err == nil {
		t.Fatal("damaged issuer accepted")
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// TestSource_ExpiryNoticeFrom180Days: the running server logs the expiry
// notice from 180 days before the CA's end, not earlier, at most once a day,
// with the date.
func TestSource_ExpiryNoticeFrom180Days(t *testing.T) {
	e := newEnv(t)
	s := mustOpen(t, e).Source
	ctx := context.Background()
	if strings.Contains(e.logs.String(), noticeMark) {
		t.Fatalf("expiry notice logged for a new CA:\n%s", e.logs.String())
	}
	e.clock.Set(s.caEnd.Add(-ExpiryNoticeWithin - time.Hour))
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
	if want := noticeMark + s.caEnd.UTC().Format(time.RFC3339) + " (180 days left)"; !strings.Contains(logs, want) {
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
	end := mustOpen(t, e).Source.caEnd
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
	end := mustOpen(t, e).Source.caEnd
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

// TestExpiryNoticeOf reads the active row only: no CA means no notice, and a CA
// inside the window gets one.
func TestExpiryNoticeOf(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, msg, ok, err := ExpiryNoticeOf(ctx, e.store, e.clock.Now()); err != nil || ok || msg != "" {
		t.Fatalf("no CA: notice %q, ok %v, err %v", msg, ok, err)
	}
	caEnd := mustOpen(t, e).Source.caEnd
	end, msg, ok, err := ExpiryNoticeOf(ctx, e.store, e.clock.Now())
	if err != nil || !ok || msg != "" || !end.Equal(caEnd) {
		t.Fatalf("new CA: end %s (want %s), notice %q, ok %v, err %v", end, caEnd, msg, ok, err)
	}
	if _, msg, _, err = ExpiryNoticeOf(ctx, e.store, caEnd.Add(-30*24*time.Hour)); err != nil || !strings.Contains(msg, "(30 days left)") {
		t.Fatalf("30 days before the end: notice %q, err %v", msg, err)
	}
}
