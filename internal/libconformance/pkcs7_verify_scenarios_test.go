package libconformance

// Strengthened oracle: constructed-scenario oracle shared by FuzzPKCS7VerifyWithOpts,
// FuzzPKCS7Verify, FuzzPKCS7VerifyWithChain and FuzzPKCS7VerifyWithChainAtTime.
//
// The fuzz body gets two extra bytes (scen, call). The original behaviour (data is a
// PKCS7 token, differential oracle) runs on every input. scen != 0 additionally
// means: data is also the CONTENT, the harness signs it with a chosen key type / certificate / signing
// mode and verifies it with a chosen call variant, and the verdict is compared with an
// EXACT expectation computed from the scenario facts (certificate validity window,
// EKU list, signing-time attribute, tampering) with plain comparisons, never by calling
// the library or crypto/x509 for the expectation.
//
// What this does NOT verify: the content-type attribute (the library has a TODO and
// does not compare it, nothing is asserted), CRLs, name constraints, RSA-PSS,
// the exact error text, and anything outside the 144 x 120 scenario x call grid.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

// signing / mutation modes of a scenario
const (
	modeNormal = iota
	modeSignTime2026
	modeSignTime2001
	modeSignTime1990
	modeSkipTime
	modeSkipCerts
	modeNoAttr
	modeDetachedSupplied
	modeDetachedMissing
	modeTamperContent
	modeTamperSig
	modeTwoSigners
	modeTwoSignersRev
	modeSHA256
	modeSHA384
	modeSHA512
	numModes
)

const numScenarios = numLeaves * numModes

type vKind int

const (
	kindOpts vKind = iota
	kindChain
	kindAtTime
	kindVerify
)

// vCall is one way of calling the verification entry point.
type vCall struct {
	kind  vKind
	ct    time.Time
	ku    []x509.ExtKeyUsage
	roots bool
	inter bool // WithOpts only: pass the intermediate in opts.Intermediates
}

var callTimes = [6]time.Time{
	{}, // zero: signing time (or now) is used
	time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
	time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC),
	time.Date(2150, 1, 1, 0, 0, 0, 0, time.UTC),
	time.Date(2001, 6, 1, 0, 0, 0, 0, time.UTC),
	time.Date(2095, 6, 1, 0, 0, 0, 0, time.UTC),
}

var callKUs = [5][]x509.ExtKeyUsage{
	nil,
	{x509.ExtKeyUsageAny},
	{x509.ExtKeyUsageCodeSigning},
	{x509.ExtKeyUsageTimeStamping},
	{x509.ExtKeyUsageServerAuth},
}

// decodeCall maps the call byte (mod 120) and the entry point to the call parameters
// that entry point really takes; the others are fixed by the entry point's contract.
func decodeCall(kind vKind, call uint8) vCall {
	c := int(call) % 120
	v := vCall{kind: kind, ct: callTimes[c%6], ku: callKUs[(c/6)%5], roots: (c/30)%2 == 0, inter: (c/60)%2 == 1}
	switch kind {
	case kindChain:
		v.ct, v.ku, v.inter = time.Time{}, nil, false
	case kindAtTime:
		v.ku, v.inter = nil, false
	case kindVerify:
		v.ct, v.ku, v.inter, v.roots = time.Time{}, nil, false, false
	}
	return v
}

type vScenario struct {
	leaf, mode int
}

func decodeScenario(scen uint8) vScenario {
	n := (int(scen) - 1) % numScenarios
	return vScenario{leaf: n % numLeaves, mode: n / numLeaves}
}

// encodeScenario is the inverse of decodeScenario (result is never 0).
func encodeScenario(leaf, mode int) uint8 { return uint8(mode*numLeaves + leaf + 1) }

// vImpl performs the verification call under test.
type vImpl func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error

func realVerify(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
	var pool *x509.CertPool
	if c.roots {
		pool = pki.roots
	}
	switch c.kind {
	case kindOpts:
		opts := x509.VerifyOptions{Roots: pool, CurrentTime: c.ct, KeyUsages: c.ku}
		if c.inter {
			opts.Intermediates = x509.NewCertPool()
			opts.Intermediates.AddCert(pki.inter)
		}
		return p7.VerifyWithOpts(opts)
	case kindChain:
		return p7.VerifyWithChain(pool)
	case kindAtTime:
		return p7.VerifyWithChainAtTime(pool, c.ct)
	default:
		return p7.Verify()
	}
}

// signTimeFor returns the signing-time attribute value of a mode (ok=false: none).
func signTimeFor(mode int, now time.Time) (time.Time, bool) {
	switch mode {
	case modeSignTime2026:
		return callTimes[1], true
	case modeSignTime2001:
		return callTimes[4], true
	case modeSignTime1990:
		return callTimes[2], true
	case modeSkipTime, modeNoAttr:
		return time.Time{}, false
	}
	return now, true
}

func ekuOK(have, want []x509.ExtKeyUsage) bool {
	if len(have) == 0 {
		return true
	}
	if want == nil {
		want = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	for _, w := range want {
		if w == x509.ExtKeyUsageAny {
			return true
		}
		if slices.Contains(have, w) {
			return true
		}
	}
	return false
}

func within(t, nb, na time.Time) bool { return !t.Before(nb) && !t.After(na) }

// expectSigner is the exact, independent expectation for one signer. why names the
// first reason of rejection ("" = accepted).
func expectSigner(pki *strongPKI, leaf, mode int, content []byte, c vCall, now time.Time) string {
	l := pki.leaves[leaf]
	if mode == modeSkipCerts {
		return "no certificate for the signer in the message"
	}
	if mode == modeTamperContent || (mode == modeDetachedMissing && len(content) > 0) {
		return "content differs from the signed content"
	}
	st, hasST := signTimeFor(mode, now)
	if hasST && !within(st, l.nb, l.na) {
		return "signing time outside the certificate validity"
	}
	if c.roots {
		ct := c.ct
		if ct.IsZero() {
			ct = now
			if hasST {
				ct = st
			}
		}
		if !within(ct, l.nb, l.na) {
			return "certificate not valid at the chain time"
		}
		if !within(ct, pki.root.NotBefore, pki.root.NotAfter) {
			return "root not valid at the chain time"
		}
		if l.viaInt {
			if !within(ct, pki.inter.NotBefore, pki.inter.NotAfter) {
				return "intermediate not valid at the chain time"
			}
			if c.kind == kindOpts && !c.inter {
				return "intermediate not supplied in opts.Intermediates"
			}
		}
		if !ekuOK(l.eku, c.ku) {
			return "extended key usage not acceptable"
		}
	}
	if mode == modeTamperSig {
		return "signature bytes tampered"
	}
	return ""
}

func expectedVerdict(pki *strongPKI, sc vScenario, content []byte, c vCall, now time.Time) string {
	signers := []int{sc.leaf}
	switch sc.mode {
	case modeTwoSigners:
		signers = []int{sc.leaf, leafExpired}
	case modeTwoSignersRev:
		signers = []int{leafExpired, sc.leaf}
	}
	for _, lf := range signers {
		if w := expectSigner(pki, lf, sc.mode, content, c, now); w != "" {
			return fmt.Sprintf("signer %s: %s", pki.leaves[lf].name, w)
		}
	}
	return ""
}

// buildScenarioToken signs content according to the scenario. The returned func
// applies the post-Parse mutation of the mode (tampering, detached content).
func buildScenarioToken(tb testing.TB, pki *strongPKI, sc vScenario, content []byte) ([]byte, func(*pkcs7.PKCS7)) {
	tb.Helper()
	key := fmt.Sprintf("%d/%d/%x", sc.leaf, sc.mode, content)
	if len(content) <= 32 {
		if v, ok := tokenCache.Load(key); ok {
			return v.([]byte), scenarioPost(sc, content)
		}
	}
	der := buildScenarioDER(tb, pki, sc, content)
	if len(content) <= 32 {
		tokenCache.Store(key, der)
	}
	return der, scenarioPost(sc, content)
}

// tokenCache avoids re-signing the same (scenario, short content) pair; the grid and the
// seed corpus repeat them. Tokens are immutable byte slices (Parse copies what it keeps).
var tokenCache sync.Map

func buildScenarioDER(tb testing.TB, pki *strongPKI, sc vScenario, content []byte) []byte {
	tb.Helper()
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		tb.Fatalf("NewSignedData: %v", err)
	}
	switch sc.mode {
	case modeSHA256:
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	case modeSHA384:
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA384)
	case modeSHA512:
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA512)
	}
	cfg := pkcs7.SignerInfoConfig{}
	switch sc.mode {
	case modeSignTime2026, modeSignTime2001, modeSignTime1990:
		st, _ := signTimeFor(sc.mode, time.Time{})
		cfg.ExtraSignedAttributes = []pkcs7.Attribute{{Type: pkcs7.OIDAttributeSigningTime, Value: st}}
	case modeSkipTime:
		cfg.SkipSigningTime = true
	case modeSkipCerts:
		cfg.SkipCertificates = true
	}
	add := func(li int) {
		l := pki.leaves[li]
		var parents []*x509.Certificate
		if l.viaInt {
			parents = []*x509.Certificate{pki.inter}
		}
		var err error
		if sc.mode == modeNoAttr {
			err = sd.SignWithoutAttr(l.cert, l.key, cfg)
			if err == nil && len(parents) > 0 {
				sd.AddCertificate(pki.inter) // SignWithoutAttr has no parents parameter
			}
		} else {
			err = sd.AddSignerChain(l.cert, l.key, parents, cfg)
		}
		if err != nil {
			tb.Fatalf("sign with %s (mode %d): %v", l.name, sc.mode, err)
		}
	}
	switch sc.mode {
	case modeTwoSigners:
		add(sc.leaf)
		add(leafExpired)
	case modeTwoSignersRev:
		add(leafExpired)
		add(sc.leaf)
	default:
		add(sc.leaf)
	}
	if sc.mode == modeDetachedSupplied || sc.mode == modeDetachedMissing {
		sd.Detach()
	}
	der, err := sd.Finish()
	if err != nil {
		tb.Fatalf("Finish: %v", err)
	}
	return der
}

func scenarioPost(sc vScenario, content []byte) func(*pkcs7.PKCS7) {
	return func(p7 *pkcs7.PKCS7) {
		switch sc.mode {
		case modeDetachedSupplied:
			p7.Content = append([]byte(nil), content...)
		case modeTamperContent:
			p7.Content = append(append([]byte(nil), p7.Content...), 'x')
		case modeTamperSig:
			// copy first: Parse may alias the input bytes, and tokens are cached
			sig := append([]byte(nil), p7.Signers[0].EncryptedDigest...)
			sig[len(sig)/2] ^= 1
			p7.Signers[0].EncryptedDigest = sig
		}
	}
}

// checkVerifyScenario runs one constructed scenario through impl and returns "" when
// the library verdict equals the independent expectation, otherwise a description.
func checkVerifyScenario(tb testing.TB, pki *strongPKI, impl vImpl, kind vKind, scen, call uint8, content []byte) string {
	sc := decodeScenario(scen)
	c := decodeCall(kind, call)
	der, post := buildScenarioToken(tb, pki, sc, content)
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return fmt.Sprintf("Parse rejects the harness-built token: %v", err)
	}
	post(p7)
	now := time.Now().UTC()
	want := expectedVerdict(pki, sc, content, c, now)
	got := impl(p7, c, pki)
	desc := fmt.Sprintf("leaf=%s mode=%d kind=%d ct=%s ku=%v roots=%v inter=%v", pki.leaves[sc.leaf].name, sc.mode, kind, c.ct.Format(time.RFC3339), c.ku, c.roots, c.inter)
	if want == "" && got != nil {
		return fmt.Sprintf("REJECTED A VALID MESSAGE (%s): %v", desc, got)
	}
	if want != "" && got == nil {
		return fmt.Sprintf("ACCEPTED AN INVALID MESSAGE (%s): expected rejection because: %s", desc, want)
	}
	return ""
}

// ---- planted bugs (used by the TestPositiveControl_* tests) ----

func plantedVerifyBugs() map[string]vImpl {
	wrap := func(f func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI, err error) error) vImpl {
		return func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error { return f(p7, c, pki, realVerify(p7, c, pki)) }
	}
	return map[string]vImpl{
		"always-accept": func(*pkcs7.PKCS7, vCall, *strongPKI) error { return nil },
		"always-reject": func(*pkcs7.PKCS7, vCall, *strongPKI) error { return errors.New("planted") },
		"ignore-explicit-time": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			c.ct = time.Time{}
			return realVerify(p7, c, pki)
		},
		"ignore-key-usages": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if c.kind == kindOpts {
				c.ku = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
			}
			return realVerify(p7, c, pki)
		},
		"nil-key-usages-mean-server-auth": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if c.kind == kindOpts && c.ku == nil {
				c.ku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			}
			return realVerify(p7, c, pki)
		},
		"ignore-truststore": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			c.roots = false
			return realVerify(p7, c, pki)
		},
		"only-first-signer-checked": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if len(p7.Signers) > 1 {
				cp := *p7
				cp.Signers = cp.Signers[:1]
				return realVerify(&cp, c, pki)
			}
			return realVerify(p7, c, pki)
		},
		"signing-time-window-not-enforced": wrap(func(_ *pkcs7.PKCS7, _ vCall, _ *strongPKI, err error) error {
			if err != nil && strings.Contains(err.Error(), "outside of certificate validity") {
				return nil
			}
			return err
		}),
		"digest-mismatch-accepted": wrap(func(_ *pkcs7.PKCS7, _ vCall, _ *strongPKI, err error) error {
			if _, ok := errors.AsType[*pkcs7.MessageDigestMismatchError](err); ok {
				return nil
			}
			return err
		}),
		"missing-signer-cert-accepted": wrap(func(_ *pkcs7.PKCS7, _ vCall, _ *strongPKI, err error) error {
			if err != nil && strings.Contains(err.Error(), "No certificate for signer") {
				return nil
			}
			return err
		}),
		"signature-failure-accepted": wrap(func(_ *pkcs7.PKCS7, _ vCall, _ *strongPKI, err error) error {
			if err != nil && !strings.HasPrefix(err.Error(), "pkcs7:") {
				return nil
			}
			return err
		}),
		"attribute-less-signer-rejected": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if len(p7.Signers) > 0 && len(p7.Signers[0].AuthenticatedAttributes) == 0 {
				return errors.New("planted: no authenticated attributes")
			}
			return realVerify(p7, c, pki)
		},
		"intermediates-taken-from-message": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if c.kind == kindOpts {
				c.inter = true
			}
			return realVerify(p7, c, pki)
		},
		"chain-checked-at-wall-clock-not-signing-time": func(p7 *pkcs7.PKCS7, c vCall, pki *strongPKI) error {
			if c.ct.IsZero() && c.kind != kindVerify {
				c.ct = time.Now()
				if c.kind == kindChain {
					c.kind = kindAtTime
				}
			}
			return realVerify(p7, c, pki)
		},
	}
}

// verifyControlGrid runs every scenario x a spread of calls through impl and returns the
// first failure message ("" if the oracle is silent everywhere).
func verifyControlGrid(tb testing.TB, impl vImpl, kind vKind) string {
	pki := getStrongPKI(tb)
	for scen := 1; scen <= numScenarios; scen++ {
		for call := 0; call < 120; call += 7 {
			content := []byte("str1-grid")
			if scen%5 == 0 {
				content = nil
			}
			if m := checkVerifyScenario(tb, pki, impl, kind, uint8(scen), uint8(call), content); m != "" {
				return m
			}
		}
	}
	return ""
}

func verifyPositiveControl(t *testing.T, kind vKind) {
	t.Helper()
	if m := verifyControlGrid(t, realVerify, kind); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	for name, bug := range plantedVerifyBugs() {
		if m := verifyControlGrid(t, bug, kind); m == "" {
			// a planted bug that is behaviourally irrelevant for this entry point is allowed only if listed
			if !bugIrrelevantFor(kind, name) {
				t.Errorf("planted bug %q is not caught by the oracle", name)
			}
		}
	}
}

// bugIrrelevantFor lists planted bugs that cannot change the behaviour of an entry point
// (they act on parameters the entry point does not take).
func bugIrrelevantFor(kind vKind, name string) bool {
	switch name {
	case "ignore-key-usages", "nil-key-usages-mean-server-auth", "intermediates-taken-from-message":
		return kind != kindOpts
	case "ignore-explicit-time":
		return kind == kindChain || kind == kindVerify
	case "ignore-truststore":
		return kind == kindVerify
	case "chain-checked-at-wall-clock-not-signing-time":
		return kind == kindVerify
	}
	return false
}

// seedCalls are the call bytes that the seed corpus rotates through: zero time, explicit
// times (inside, before, after, expired-window, not-yet-valid-window), every KU list,
// no truststore, intermediates supplied.
var seedCalls = [...]uint8{0, 1, 4, 2, 3, 5, 7, 12, 13, 19, 25, 30, 31, 60, 61, 67}

// addVerifyScenarioSeeds adds the constructed-scenario seeds: every (leaf, mode) scenario
// with five of the call variants (rotating), plus empty-content variants of the
// detached/tamper modes.
func addVerifyScenarioSeeds(f *testing.F, kind vKind) {
	content := []byte("str1-verify-content")
	for scen := 1; scen <= numScenarios; scen++ {
		for j := range 5 {
			f.Add(content, uint8(scen), seedCalls[(scen*5+j)%len(seedCalls)])
		}
	}
	for _, mode := range []int{modeNormal, modeDetachedSupplied, modeDetachedMissing, modeTamperContent, modeNoAttr} {
		f.Add([]byte{}, encodeScenario(leafPlain, mode), uint8(0))
		f.Add([]byte{}, encodeScenario(leafPlain, mode), uint8(1))
	}
}

func TestPositiveControl_PKCS7VerifyWithOpts(t *testing.T)  { verifyPositiveControl(t, kindOpts) }
func TestPositiveControl_PKCS7Verify(t *testing.T)          { verifyPositiveControl(t, kindVerify) }
func TestPositiveControl_PKCS7VerifyWithChain(t *testing.T) { verifyPositiveControl(t, kindChain) }
func TestPositiveControl_PKCS7VerifyWithChainAtTime(t *testing.T) {
	verifyPositiveControl(t, kindAtTime)
}
