package licenseverify

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// SECREVIEW-TAILS-JAN01-1: the licence is judged at the latest of the host clock, the clock
// mark minus ClockMarkSkew and the time floor, but the signing key's validity end was judged
// at the host clock and the floor only. A host whose recorded mark is past the key's last
// valid day could set its clock back to before that day (still after the build floor) and the
// licence signed by the expired key granted again, judged at the mark for its own dates.

// datedLicence signs lic with a licence key whose last valid day is lastDay.
func datedLicence(t *testing.T, lic License, lastDay time.Time) (string, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	lic.KeyID = "license-2026"
	token, err := Issue(lic, priv)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	reg := trust.NewRegistry()
	if err := reg.AddValidUntil(trust.PurposeLicense, lic.KeyID, pub, lastDay); err != nil {
		t.Fatalf("AddValidUntil: %v", err)
	}
	return token, reg
}

// TestEvaluateWithClock_KeyExpiryJudgedAtMark: a clock set back behind the mark never brings
// back a licence-signing key that the mark says has expired; the key is judged at the same
// time as the licence.
func TestEvaluateWithClock_KeyExpiryJudgedAtMark(t *testing.T) {
	// The registry judges validity ends against the real clock, so the key's dates are placed
	// around it: in date by the (set-back) host clock, expired by the mark.
	now := time.Now().UTC()
	lastDay := now.Add(10 * 24 * time.Hour)
	mark := now.Add(60 * 24 * time.Hour)
	lic := License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	token, reg := datedLicence(t, lic, lastDay)

	if st := EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: now}); !st.Grants() {
		t.Fatalf("premise: with no mark the key is in date and the licence grants, got %s (%s)", st.State, st.Reason)
	}
	for _, c := range []Clock{
		{Now: now, Mark: mark},
		{Now: now, Mark: mark, Floor: now.Add(-24 * time.Hour)},
		{Now: now, Floor: mark}, // the floor path, for symmetry
	} {
		st := EvaluateWithClock(token, reg, "", DefaultGrace, c)
		if st.Grants() || st.State != StateInvalid {
			t.Fatalf("clock %+v: state = %s (%s), want %s: the key expired before the time the licence is judged at",
				c, st.State, st.Reason, StateInvalid)
		}
		if !strings.Contains(st.Reason, "past its validity end") || !strings.Contains(st.Reason, "set back") {
			t.Fatalf("clock %+v: reason must name the expired key, got %q", c, st.Reason)
		}
	}
}

// TestEvaluateWithClock_KeyInDateAtMarkStillGrants: judging the key at the mark only brings
// its expiry closer; a key in date at the mark keeps granting.
func TestEvaluateWithClock_KeyInDateAtMarkStillGrants(t *testing.T) {
	now := time.Now().UTC()
	lic := License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	token, reg := datedLicence(t, lic, now.Add(200*24*time.Hour))
	st := EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: now, Mark: now.Add(60 * 24 * time.Hour)})
	if !st.Grants() {
		t.Fatalf("key in date at the mark: state = %s (%s), want granting", st.State, st.Reason)
	}
}

// TestCheck_KeyExpiryUsesRegistryClock: Check (the licence-file reload) keeps judging the key
// at the registry's own clock and floor; only the evaluation carries the mark.
func TestCheck_KeyExpiryUsesRegistryClock(t *testing.T) {
	now := time.Now().UTC()
	lic := License{Licensee: "ACME", IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	token, reg := datedLicence(t, lic, now.Add(10*24*time.Hour))
	if err := Check(token, reg); err != nil {
		t.Fatalf("key in date: Check = %v", err)
	}
	reg.RaiseTimeFloor(now.Add(60 * 24 * time.Hour))
	if err := Check(token, reg); !errors.Is(err, trust.ErrKeyExpired) {
		t.Fatalf("key expired at the floor: Check = %v, want ErrKeyExpired", err)
	}
}
