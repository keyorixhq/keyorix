package servercert

import (
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
)

func byoConfig(names []string, bundle string) config.CertificatesConfig {
	return config.CertificatesConfig{
		Source: config.CertSourceBYO,
		Names:  names,
		BYO:    config.BYOCertConfig{CertFile: "server.crt", KeyFile: "server.key", CABundleFile: bundle},
	}
}

func fixedClock(at time.Time) func() time.Time { return func() time.Time { return at } }

// TestBYOValidator_Table is ADR-126 section 3's byo table: every bad pair is
// refused with its own reason, the same function judging the pair at start and
// on reload (the Reloader hook is Validator.Hook, see TestBYOReloader_*).
func TestBYOValidator_Table(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	inter := newTestCA(t, "Org Issuing CA", root)
	otherRoot := newTestCA(t, "Somebody Else", nil)
	names := []string{"keyorix.lab.example", "10.20.0.5"}
	good := leafSpec{dns: []string{"keyorix.lab.example"}, ips: []string{"10.20.0.5"}}

	implausible := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)

	type row struct {
		name       string
		spec       leafSpec
		signer     *testCA
		noInter    bool // leave the intermediate out of the presented chain
		now        time.Time
		wantReason Reason // "" = accepted
		wantWarn   string // substring of a warning, "" = no warning expected
		wantInMsg  string // substring of the refusal text
	}
	rows := []row{
		{name: "good pair through an intermediate", spec: good, signer: inter},
		{name: "good RSA 2048", spec: withKey(good, rsaKey(t, 2048)), signer: inter},
		{name: "good ECDSA P-384", spec: withKey(good, ecKey(t, elliptic.P384())), signer: inter},
		{name: "good Ed25519", spec: withKey(good, edKey(t)), signer: inter},
		{name: "RSA 1024 is weak", spec: withKey(good, rsaKey(t, 1024)), signer: inter,
			wantReason: ReasonWeakKey, wantInMsg: "RSA key of 1024 bits"},
		{name: "ECDSA P-224 is weak", spec: withKey(good, ecKey(t, elliptic.P224())), signer: inter,
			wantReason: ReasonWeakKey, wantInMsg: "P-224"},
		{name: "CN-only certificate", spec: leafSpec{cn: "keyorix.lab.example"}, signer: inter,
			wantReason: ReasonNoSAN, wantInMsg: "only a common name"},
		{name: "a configured name is missing", spec: leafSpec{dns: []string{"keyorix.lab.example"}}, signer: inter,
			wantReason: ReasonNameNotCovered, wantInMsg: "10.20.0.5"},
		{name: "a subdomain is not the name", spec: leafSpec{dns: []string{"www.keyorix.lab.example"}, ips: []string{"10.20.0.5"}}, signer: inter,
			wantReason: ReasonNameNotCovered, wantInMsg: "keyorix.lab.example"},
		{name: "wrong EKU (client auth only)", spec: withEKU(good, x509.ExtKeyUsageClientAuth), signer: inter,
			wantReason: ReasonWrongUsage, wantInMsg: "TLS server"},
		{name: "does not chain to the bundle", spec: good, signer: otherRoot,
			wantReason: ReasonChain, wantInMsg: "ca_bundle_file"},
		{name: "intermediate missing from the cert file", spec: good, signer: inter, noInter: true,
			wantReason: ReasonChain, wantInMsg: "intermediate"},
		{name: "expired on a plausible clock", spec: withWindow(good, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -1)), signer: inter,
			wantReason: ReasonExpired, wantInMsg: "expired on"},
		{name: "not yet valid on a plausible clock", spec: withWindow(good, testNow.AddDate(0, 0, 2), testNow.AddDate(1, 0, 0)), signer: inter,
			wantReason: ReasonNotYetValid, wantInMsg: "not valid until"},
		{name: "expired on an implausible clock: warn and accept", spec: withWindow(good, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -1)), signer: inter,
			now: implausible, wantWarn: "earlier than this build"},
		{name: "less than 30 days left: accept with a warning", spec: withWindow(good, testNow.AddDate(0, -3, 0), testNow.AddDate(0, 0, 12)), signer: inter,
			wantWarn: "expires in 12 days"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bundle := writeBundle(t, dir, root)
			v, err := NewBYOValidator(byoConfig(names, bundle), testBuildDate)
			if err != nil {
				t.Fatal(err)
			}
			now := tc.now
			if now.IsZero() {
				now = testNow
			}
			v.now = fixedClock(now)
			leafDER, key := issue(t, tc.signer, tc.spec)
			chain := [][]byte{leafDER}
			if tc.signer == inter && !tc.noInter {
				chain = append(chain, inter.cert.Raw)
			}
			res := v.Check(tlsCert(t, key, chain...))
			err = res.Err()
			if tc.wantReason == "" {
				if err != nil {
					t.Fatalf("refused a pair that must be accepted: %v", err)
				}
			} else {
				if err == nil {
					t.Fatalf("accepted a pair that must be refused (%s)", tc.wantReason)
				}
				if e, ok := errors.AsType[*Error](err); !ok || e.Reason != tc.wantReason {
					t.Fatalf("reason %v, want %s (error %q)", reasonOf(err), tc.wantReason, err)
				}
				if !strings.Contains(err.Error(), tc.wantInMsg) {
					t.Fatalf("refusal %q does not say %q", err, tc.wantInMsg)
				}
			}
			// One problem per bad pair: an expired or not-yet-valid leaf is not
			// also reported as "a CA certificate in the chain is expired" (L5).
			if tc.wantReason != "" && len(res.Problems) != 1 {
				t.Fatalf("%d problems, want 1: %v", len(res.Problems), res.Problems)
			}
			var texts []string
			expiring := false
			for _, w := range res.Warnings {
				texts = append(texts, w.Text)
				expiring = expiring || w.Expiring
			}
			if want := strings.Contains(tc.wantWarn, "expires in"); expiring != want {
				t.Fatalf("Expiring warning = %v, want %v (%q)", expiring, want, texts)
			}
			joined := strings.Join(texts, " | ")
			if tc.wantWarn != "" && !strings.Contains(joined, tc.wantWarn) {
				t.Fatalf("warnings %q do not say %q", joined, tc.wantWarn)
			}
			if tc.wantWarn == "" && tc.wantReason == "" && len(res.Warnings) > 0 {
				t.Fatalf("unexpected warnings on a good pair: %q", joined)
			}
		})
	}
}

func reasonOf(err error) Reason {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Reason
	}
	return "<not a servercert.Error>"
}

func withKey(s leafSpec, k crypto.Signer) leafSpec { s.key = k; return s }
func withEKU(s leafSpec, u ...x509.ExtKeyUsage) leafSpec {
	s.eku = u
	return s
}
func withWindow(s leafSpec, nb, na time.Time) leafSpec {
	s.notBefore, s.notAfter = nb, na
	return s
}

// TestNewBYOValidator_Refusals: what the validator itself refuses to be built on.
func TestNewBYOValidator_Refusals(t *testing.T) {
	dir := t.TempDir()
	root := newTestCA(t, "Org Root", nil)
	bundle := writeBundle(t, dir, root)
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("# no certificates here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		cfg    config.CertificatesConfig
		reason Reason
		inMsg  string
	}{
		{"no names", byoConfig(nil, bundle), ReasonNoNames, "server.certificates.names"},
		{"bundle missing", byoConfig([]string{"a.example"}, filepath.Join(dir, "nope.pem")), ReasonBundle, "ca_bundle_file"},
		{"bundle without certificates", byoConfig([]string{"a.example"}, empty), ReasonBundle, "no certificate"},
		{"not byo", config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"a.example"}}, ReasonNotBYO, "byo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewBYOValidator(tc.cfg, testBuildDate)
			if err == nil {
				t.Fatal("built a validator it must refuse")
			}
			if reasonOf(err) != tc.reason || !strings.Contains(err.Error(), tc.inMsg) {
				t.Fatalf("got %s %q, want %s mentioning %q", reasonOf(err), err, tc.reason, tc.inMsg)
			}
		})
	}
	// An empty ca_bundle_file means the system roots: building succeeds.
	if _, err := NewBYOValidator(byoConfig([]string{"a.example"}, ""), testBuildDate); err != nil {
		t.Fatalf("empty ca_bundle_file (system roots) refused: %v", err)
	}
}

// TestBYOReloader_StartAndReload drives the real files through the Reloader:
// a bad pair refuses the start; on reload a bad pair is never served, the
// previous one stays, and the rejection is reported with its reason.
func TestBYOReloader_StartAndReload(t *testing.T) {
	tlsreloadInterval(t, 0)
	root := newTestCA(t, "Org Root", nil)
	names := []string{"keyorix.lab.example"}
	dir := t.TempDir()
	bundle := writeBundle(t, dir, root)
	cfg := byoConfig(names, bundle)

	// Start refused: missing name.
	der, key := issue(t, root, leafSpec{dns: []string{"other.example"}})
	cfg.BYO.CertFile, cfg.BYO.KeyFile = writePair(t, dir, key, der)
	var events Events
	if _, err := NewBYOReloader(cfg, testBuildDate, "HTTP", events); reasonOf(err) != ReasonNameNotCovered {
		t.Fatalf("start with an uncovered name: got %v, want a %s refusal", err, ReasonNameNotCovered)
	} else if !strings.Contains(err.Error(), "keyorix.lab.example") {
		t.Fatalf("start refusal %q does not name the missing name", err)
	}

	// Good start.
	der, key = issue(t, root, leafSpec{dns: names})
	writePair(t, dir, key, der)
	var accepted, rejected []string
	events = Events{
		Accepted: func(listener, fp string, notAfter time.Time) { accepted = append(accepted, listener+" "+fp) },
		Rejected: func(listener string, reason Reason, detail string) {
			rejected = append(rejected, listener+" "+string(reason)+" "+detail)
		},
	}
	r, err := NewBYOReloader(cfg, testBuildDate, "HTTP", events)
	if err != nil {
		t.Fatal(err)
	}
	served := func() *x509.Certificate {
		c, err := r.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		l, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := served().SerialNumber

	// Rotation to an RSA-1024 pair: refused, previous served, reported once.
	der2, key2 := issue(t, root, leafSpec{dns: names, key: rsaKey(t, 1024)})
	writePair(t, dir, key2, der2)
	bump(t, cfg.BYO.CertFile, cfg.BYO.KeyFile)
	for range 2 {
		if got := served().SerialNumber; got.Cmp(first) != 0 {
			t.Fatalf("served serial %v after a refused rotation, want the previous %v", got, first)
		}
	}
	if len(rejected) != 1 || !strings.Contains(rejected[0], "HTTP "+string(ReasonWeakKey)) {
		t.Fatalf("rejections %q, want one weak-key rejection on HTTP", rejected)
	}
	if len(accepted) != 0 {
		t.Fatalf("accepted %q on a refused rotation", accepted)
	}

	// Rotation to a good pair: served and reported.
	der3, key3 := issue(t, root, leafSpec{dns: names})
	writePair(t, dir, key3, der3)
	bump(t, cfg.BYO.CertFile, cfg.BYO.KeyFile)
	if got := served(); got.SerialNumber.Cmp(first) == 0 {
		t.Fatal("a good rotation was not served")
	}
	if len(accepted) != 1 || !strings.HasPrefix(accepted[0], "HTTP SHA256:") {
		t.Fatalf("accepted %q, want one HTTP fingerprint", accepted)
	}
}

func tlsreloadInterval(t *testing.T, d time.Duration) {
	t.Helper()
	old := tlsreload.CheckInterval
	tlsreload.CheckInterval = d
	t.Cleanup(func() { tlsreload.CheckInterval = old })
}

// bump moves the files' mtimes forward so a rewrite is noticed on coarse
// filesystems too (the Reloader also compares content).
func bump(t *testing.T, files ...string) {
	t.Helper()
	future := time.Now().Add(time.Hour)
	for _, f := range files {
		if err := os.Chtimes(f, future, future); err != nil {
			t.Fatal(err)
		}
	}
}
