package privateca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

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
	if ExpiryNoticeWithin != noticeWithin {
		t.Fatalf("ExpiryNoticeWithin %s, the behavioural tests assume %s", ExpiryNoticeWithin, noticeWithin)
	}
	if !end.Equal(caEndOf(t, e, o)) || !end.Equal(o.Source.caEnd) {
		t.Fatalf("source CA end %s, want %s", o.Source.caEnd, end)
	}
	if _, err := CAEnd([]byte("x"), r.IssuerCertDER); err == nil {
		t.Fatal("damaged root accepted")
	}
	if _, err := CAEnd(r.RootCertDER, []byte("x")); err == nil {
		t.Fatal("damaged issuer accepted")
	}
}

// TestCAEnd_DifferentEnds: a fresh CA's root and issuer end in the same second,
// so certificates with different ends show that the earlier one wins, in
// either order.
func TestCAEnd_DifferentEnds(t *testing.T) {
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	early, late := certEnding(t, base.Add(5*24*time.Hour)), certEnding(t, base.Add(10*24*time.Hour))
	if end, err := CAEnd(late, early); err != nil || !end.Equal(base.Add(5*24*time.Hour)) {
		t.Fatalf("issuer ends first: CAEnd %s, %v; want the issuer's end", end, err)
	}
	if end, err := CAEnd(early, late); err != nil || !end.Equal(base.Add(5*24*time.Hour)) {
		t.Fatalf("root ends first: CAEnd %s, %v; want the root's end", end, err)
	}
}

// certEnding is a throwaway self-signed certificate ending at notAfter.
func certEnding(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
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
