package licenseverify

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// The dates below are far enough ahead that the real clock of the machine running the test
// never passes them (the registry judges a key at max(its own clock, the evaluation time)).
const (
	keyEndDay  = "2090-06-30"           // the key's last trusted day
	keyEndLast = "2090-06-30T23:59:59Z" // the last whole second a binary still trusts the key
	keyEndCut  = "2090-07-01T00:00:00Z" // the first instant a binary refuses it
	issueDay   = "2089-06-30T12:00:00Z" // a "now" well before the key's end
	testKeyID  = "license-test"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("bad test time %q: %v", s, err)
	}
	return v
}

// testKey returns a key (from a parsed key line, as the tool gets it) and its private half.
func testKey(t *testing.T, id, validUntil string) (trust.KeyInfo, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	line := id + "=" + trust.EncodePublicKeyBase64(pub)
	if validUntil != "" {
		line += "@" + validUntil
	}
	ks, err := trust.ParseKeyFile(trust.PurposeLicense, []byte(line+"\n"))
	if err != nil || len(ks) != 1 {
		t.Fatalf("parse test key line: %v (%d keys)", err, len(ks))
	}
	return ks[0], priv
}

func licenseEnding(t *testing.T, notAfter string, features ...string) License {
	t.Helper()
	na := mustTime(t, notAfter)
	lic := License{Licensee: "ACME", KeyID: testKeyID, Features: features, IssuedAt: mustTime(t, issueDay), NotAfter: na}
	if len(features) > 0 {
		lic.DeploymentID = "dep-1"
	}
	return lic
}

// TestCheckIssuePolicyForKey_Boundary pins the rule: a binary refuses the key from 00:00 UTC on the
// day after its validity date (KeyInfo.Expired), a licence is granting AT its not_after, so not_after
// must be strictly before that instant.
func TestCheckIssuePolicyForKey_Boundary(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	now := mustTime(t, issueDay)
	for _, tc := range []struct {
		name     string
		notAfter string
		features []string
		ok       bool
	}{
		{"last whole second the key is trusted", keyEndLast, []string{FeatureAirgapUpdates}, true},
		{"last nanosecond the key is trusted", "2090-06-30T23:59:59.999999999Z", []string{FeatureAirgapUpdates}, true},
		{"one second later", "2090-07-01T00:00:01Z", []string{FeatureAirgapUpdates}, false},
		{"exactly the instant the key is refused", keyEndCut, []string{FeatureAirgapUpdates}, false},
		{"one second before the instant the key is refused", "2090-06-30T23:59:59Z", []string{FeatureAirgapUpdates}, true},
		{"exactly 00:00 on the validity date", "2090-06-30T00:00:00Z", []string{FeatureAirgapUpdates}, true},
		{"a day after the end", "2090-07-01T12:00:00Z", []string{FeatureAirgapUpdates}, false},
		{"featureless licence inside", keyEndLast, nil, true},
		{"featureless licence one second later", "2090-07-01T00:00:01Z", nil, false},
		{"featureless licence exactly at the cut", keyEndCut, nil, false},
		{"far too long", "2099-01-01T00:00:00Z", nil, false},
		{"short term", "2089-09-01T00:00:00Z", []string{FeatureAirgapUpdates}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckIssuePolicyForKey(licenseEnding(t, tc.notAfter, tc.features...), key, now)
			switch {
			case tc.ok && err != nil:
				t.Fatalf("refused: %v", err)
			case !tc.ok && !errors.Is(err, ErrNotAfterPastKeyEnd):
				t.Fatalf("err = %v, want ErrNotAfterPastKeyEnd", err)
			}
		})
	}
}

// TestCheckIssuePolicyForKey_ZoneIsIrrelevant: not_after is compared as an instant and named in UTC;
// a wall-clock reading of the date in another zone must not decide.
func TestCheckIssuePolicyForKey_ZoneIsIrrelevant(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	now := mustTime(t, issueDay)
	// 2090-07-01T01:00+02:00 is 2090-06-30T23:00Z: inside although the local date is the 1st.
	inside := licenseEnding(t, "2090-07-01T01:00:00+02:00")
	if err := CheckIssuePolicyForKey(inside, key, now); err != nil {
		t.Fatalf("23:00Z on the end day refused: %v", err)
	}
	// 2090-07-01T02:00+02:00 is exactly the cut (00:00Z).
	cut := licenseEnding(t, "2090-07-01T02:00:00+02:00")
	err := CheckIssuePolicyForKey(cut, key, now)
	if !errors.Is(err, ErrNotAfterPastKeyEnd) {
		t.Fatalf("00:00Z on the day after accepted: %v", err)
	}
	if !strings.Contains(err.Error(), "2090-07-01T00:00:00Z") || strings.Contains(err.Error(), "+02:00") {
		t.Fatalf("message must name not_after in UTC: %v", err)
	}
	// A western zone: 2090-06-30T20:00-05:00 is 2090-07-01T01:00Z: refused although the local date is the 30th.
	west := licenseEnding(t, "2090-06-30T20:00:00-05:00")
	if err := CheckIssuePolicyForKey(west, key, now); !errors.Is(err, ErrNotAfterPastKeyEnd) {
		t.Fatalf("01:00Z on the day after accepted: %v", err)
	}
}

// TestCheckIssuePolicyForKey_Message: the refusal names the key-id, its validity date, the requested
// not_after and both ways out.
func TestCheckIssuePolicyForKey_Message(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	err := CheckIssuePolicyForKey(licenseEnding(t, "2093-01-05T00:00:00Z"), key, mustTime(t, issueDay))
	if !errors.Is(err, ErrNotAfterPastKeyEnd) {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{testKeyID, keyEndDay, "2093-01-05T00:00:00Z", "shorter", "successor"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
}

// TestCheckIssuePolicyForKey_KeyAlreadyEnded: a key past its end at issuance is refused with its
// own message, also for a licence that is itself already expired.
func TestCheckIssuePolicyForKey_KeyAlreadyEnded(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	lic := licenseEnding(t, "2090-01-01T00:00:00Z", FeatureAirgapUpdates) // well inside the key's life
	if err := CheckIssuePolicyForKey(lic, key, mustTime(t, keyEndLast)); err != nil {
		t.Fatalf("last second of the end day: %v", err)
	}
	for _, at := range []string{keyEndCut, "2090-08-01T00:00:00Z"} {
		err := CheckIssuePolicyForKey(lic, key, mustTime(t, at))
		if !errors.Is(err, ErrKeyPastEnd) || errors.Is(err, ErrNotAfterPastKeyEnd) {
			t.Fatalf("issued at %s: err = %v, want ErrKeyPastEnd only", at, err)
		}
		for _, want := range []string{testKeyID, keyEndDay} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("message lacks %q: %v", want, err)
			}
		}
	}
}

// TestCheckIssuePolicyForKey_NegativeDaysToken: the already-expired proof token (not_after in the past,
// issued_at a year before it) passes against a live key.
func TestCheckIssuePolicyForKey_NegativeDaysToken(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	now := mustTime(t, issueDay)
	na := now.Add(-60 * 24 * time.Hour)
	lic := License{Licensee: "Proof", KeyID: testKeyID, IssuedAt: na.Add(-365 * 24 * time.Hour), NotAfter: na}
	if err := CheckIssuePolicyForKey(lic, key, now); err != nil {
		t.Fatalf("expired token against a live key refused: %v", err)
	}
}

// TestCheckIssuePolicyForKey_KeyWithoutEnd: a key line with no date, and a licence naming another key.
func TestCheckIssuePolicyForKey_KeyWithoutEnd(t *testing.T) {
	undated, _ := testKey(t, testKeyID, "")
	now := mustTime(t, issueDay)
	if err := CheckIssuePolicyForKey(licenseEnding(t, keyEndLast), undated, now); !errors.Is(err, ErrKeyNoEnd) {
		t.Fatalf("undated key: err = %v, want ErrKeyNoEnd", err)
	}
	key, _ := testKey(t, "other-key", keyEndDay)
	if err := CheckIssuePolicyForKey(licenseEnding(t, keyEndLast), key, now); err == nil || !strings.Contains(err.Error(), "other-key") {
		t.Fatalf("licence names %q, key is other-key: err = %v, want a refusal naming both", testKeyID, err)
	}
	if err := CheckIssuePolicyForKey(licenseEnding(t, keyEndLast), trust.KeyInfo{}, now); err == nil {
		t.Fatal("zero KeyInfo accepted")
	}
}

// TestCheckIssuePolicyForKey_KeepsTheBasePolicy: the binding and issued_at rules still apply.
func TestCheckIssuePolicyForKey_KeepsTheBasePolicy(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	now := mustTime(t, issueDay)
	unbound := licenseEnding(t, keyEndLast, FeatureAirgapUpdates)
	unbound.DeploymentID = ""
	if err := CheckIssuePolicyForKey(unbound, key, now); !errors.Is(err, ErrUnboundFeatures) {
		t.Fatalf("unbound feature licence: %v", err)
	}
	late := licenseEnding(t, "2089-07-01T00:00:00Z")
	late.IssuedAt = late.NotAfter.Add(time.Second)
	if err := CheckIssuePolicyForKey(late, key, now); err == nil || !strings.Contains(err.Error(), "issued_at") {
		t.Fatalf("issued_at after not_after: %v", err)
	}
}

// TestLookupIssueKey: each way the key cannot be learned is a refusal that names its reason.
func TestLookupIssueKey(t *testing.T) {
	pubA, _, _ := ed25519.GenerateKey(nil)
	pubB, _, _ := ed25519.GenerateKey(nil)
	a := trust.EncodePublicKeyBase64(pubA)
	b := trust.EncodePublicKeyBase64(pubB)
	file := "# release keys\nlicense-a=" + a + "@2090-06-30\n\nlicense-b=" + b + "@2091-12-31 # successor\n"
	got, err := LookupIssueKey([]byte(file), "license-b", "")
	if err != nil || got.KeyID != "license-b" || got.ValidUntil.Format("2006-01-02") != "2091-12-31" || got.Line != 4 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := LookupIssueKey([]byte(file), "license-b", "2091-12-31"); err != nil {
		t.Fatalf("matching confirmation refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		file    string
		keyID   string
		confirm string
		want    string
	}{
		{"empty file", "", "license-a", "", "no keys"},
		{"only comments", "# nothing\n", "license-a", "", "no keys"},
		{"key-id not in the file", file, "license-c", "", "license-a, license-b"},
		{"empty key-id", file, "", "", "key-id"},
		{"line without a date", "license-a=" + a + "\n", "license-a", "", "validity end"},
		{"unparsable date", "license-a=" + a + "@2090-13-40\n", "license-a", "", "line 1"},
		{"date not zero padded", "license-a=" + a + "@2090-6-30\n", "license-a", "", "line 1"},
		{"garbage line", "not a key line\n", "license-a", "", "line 1"},
		{"two keys one id", "license-a=" + a + "@2090-06-30\nlicense-a=" + b + "@2090-06-30\n", "license-a", "", "line 2"},
		{"confirmation differs", file, "license-a", "2090-07-01", "2090-06-30"},
		{"confirmation unparsable", file, "license-a", "tomorrow", "--key-valid-until"},
		{"key-id is a look-alike", file, "License-A", "", "license-a, license-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := LookupIssueKey([]byte(tc.file), tc.keyID, tc.confirm)
			if err == nil {
				t.Fatalf("accepted: %+v", k)
			}
			if !errors.Is(err, ErrIssueKey) {
				t.Errorf("err does not wrap ErrIssueKey: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
			if !k.ValidUntil.IsZero() || k.KeyID != "" {
				t.Errorf("a refusal returned a key: %+v", k)
			}
		})
	}
}

// TestCheckSigningKey: the date is the date of the key that signs.
func TestCheckSigningKey(t *testing.T) {
	key, priv := testKey(t, testKeyID, keyEndDay)
	if err := CheckSigningKey(key, priv); err != nil {
		t.Fatalf("own key refused: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if err := CheckSigningKey(key, other); err == nil || !strings.Contains(err.Error(), testKeyID) {
		t.Fatalf("another private key: %v", err)
	}
	if err := CheckSigningKey(key, nil); err == nil {
		t.Fatal("nil private key accepted")
	}
}

// TestIssueChecked_KeyEnd: the issuing path takes the key, refuses with no token, and what it signs
// is what a verifier built from the same key line accepts until the last second and refuses after.
func TestIssueChecked_KeyEnd(t *testing.T) {
	key, priv := testKey(t, testKeyID, keyEndDay)
	now := mustTime(t, issueDay)

	tooLong := licenseEnding(t, "2091-01-01T00:00:00Z", FeatureAirgapUpdates)
	if tok, err := IssueChecked(tooLong, key, priv, now); !errors.Is(err, ErrNotAfterPastKeyEnd) || tok != "" {
		t.Fatalf("too long: token %q, err %v; want a refusal and no token", tok, err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if tok, err := IssueChecked(licenseEnding(t, keyEndLast, FeatureAirgapUpdates), key, other, now); err == nil || tok != "" {
		t.Fatalf("wrong private key: token %q, err %v", tok, err)
	}

	lic := licenseEnding(t, keyEndLast, FeatureAirgapUpdates)
	tok, err := IssueChecked(lic, key, priv, now)
	if err != nil || tok == "" {
		t.Fatalf("last second: token %q, err %v", tok, err)
	}

	reg := trust.NewRegistry()
	if err := reg.AddValidUntil(trust.PurposeLicense, key.KeyID, key.PublicKey, key.ValidUntil); err != nil {
		t.Fatal(err)
	}
	if st := Evaluate(tok, reg, "dep-1", lic.NotAfter, 0); !st.Grants() {
		t.Fatalf("at not_after (last trusted second): state %s (%s), want a granting licence", st.State, st.Reason)
	}
	if st := Evaluate(tok, reg, "dep-1", mustTime(t, keyEndCut), 0); st.State != StateInvalid || !strings.Contains(st.Reason, "validity end") {
		t.Fatalf("at the cut: state %s (%s), want invalid (key past its validity end)", st.State, st.Reason)
	}
}

// TestKeyEndMargin: the margin printed on success.
func TestKeyEndMargin(t *testing.T) {
	key, _ := testKey(t, testKeyID, keyEndDay)
	if got := KeyEndMargin(licenseEnding(t, keyEndLast), key); got != time.Second {
		t.Fatalf("margin at the last second = %s, want 1s", got)
	}
	if got := KeyEndMargin(licenseEnding(t, "2090-06-29T00:00:00Z"), key); got != 48*time.Hour {
		t.Fatalf("margin = %s, want 48h", got)
	}
}
