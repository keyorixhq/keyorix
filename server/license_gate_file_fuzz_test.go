package main

// license_gate_file_fuzz_test.go -- ELIC1: FuzzLicenseGateFile.
//
// Drives the REAL server boot path for the licence: loadLicenseToken(path) (the file read
// of wireLicenseGate) -> license.NewGate(token, reg, deploymentID, grace) -> Status /
// HasFeature, over a hostile licence FILE (missing, directory, FIFO, dangling symlink,
// symlink to a file, regular file) holding hostile content (valid, expired, in-grace,
// tampered, foreign signature, unknown key-id, wrong deployment, truncated, raw bytes,
// empty), under three registries (the trusted fuzz key, an empty registry, nil -- what
// wireLicenseGate passes when the embedded key spec is malformed). The decision itself
// (Evaluate, parseToken) is fuzzed in pkg/licenseverify and is not repeated; this target
// judges what the boot path does with the FILE and whether the gate fails closed.
//
// Oracles:
//   G1 UNREADABLE-IS-BASELINE. A missing, directory, FIFO or dangling-symlink licence file
//      yields the token "" (no hang: a FIFO is refused, not waited on) and a gate in StateNone
//      that grants nothing.
//   G2 NEVER-GRANTS-WITHOUT-A-VERIFIABLE-TOKEN. Status.Grants() / HasFeature(f) only when an
//      independent decider (a local restatement of the token format: strict base64url, a
//      strict format-1 payload, a strict signature set in which an ed25519 signature by the
//      trusted key verifies and no entry is malformed, of an unknown algorithm or a bad
//      signature by that key, deployment binding, expiry+grace)
//      says the token is verifiable and in date, under a registry that trusts the key. A nil or
//      empty registry, a tampered / foreign / unknown-key / truncated token, an expired one or a
//      deployment mismatch never grants.
//   G3 EFFECTIVE FEATURES. Features is empty whenever the state does not grant; when it grants,
//      every feature is one the signed payload carries (none invented) and HasFeature(f) agrees
//      with Features for the gated feature keys and a hostile probe string.
//   G4 LIVENESS. A valid in-date token in a regular file under the trusted registry grants its
//      features (the gate is not denying everything).
//   G5 NIL GATE. (*Gate)(nil) grants nothing and does not panic.
//   Plus O1 no-panic and a 5 s hang bound on the read.
//
// What this does NOT verify: Evaluate's own decision beyond the restated rules above (it is
// the subject of its own fuzzers); the live reload (the server evaluates freshly per call; a
// file that changes after boot is not re-read, the token is captured once); log output of the
// WARNING line; the scheduler_license_expiry path; that a partially written file (mid-write
// read) is refused.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

const gfKeyID = "gf-lic"

var gfPriv = ed25519.NewKeyFromSeed([]byte("elic1-gate-key-synthetic-seed-32"))

const (
	gfFileRegular = iota
	gfFileMissing
	gfFileDir
	gfFileFIFO
	gfFileDangling
	gfFileSymlink
	gfFileModes
)

const (
	gfTokValid = iota
	gfTokExpired
	gfTokGrace
	gfTokTampered
	gfTokForeign
	gfTokUnknownKey
	gfTokWrongDep
	gfTokTruncated
	gfTokRaw
	gfTokEmpty
	gfTokDepMatch
	gfTokKinds
)

const (
	gfRegTrusted = iota
	gfRegEmpty
	gfRegNil
	gfRegModes
)

type gfScenario struct {
	file, tok, reg int
	dep            string
	content        []byte
}

func gfMint(l license.License, priv ed25519.PrivateKey) string {
	s, err := license.Issue(l, priv)
	if err != nil {
		panic(err)
	}
	return s
}

func gfDecode(data []byte) gfScenario {
	b := func(i int) int {
		if i < len(data) {
			return int(data[i])
		}
		return 0
	}
	deps := []string{"", "dep-A", "dep-B"}
	sc := gfScenario{file: b(0) % gfFileModes, tok: b(1) % gfTokKinds, reg: b(2) % gfRegModes, dep: deps[b(3)%3]}
	var rest []byte
	if len(data) > 4 {
		rest = data[4:]
	}
	now := time.Now()
	l := license.License{Licensee: "Synthetic Co", Plan: "enterprise", Features: []string{license.FeatureBilling, license.FeatureAirgapUpdates}, IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), KeyID: gfKeyID}
	var tok string
	switch sc.tok {
	case gfTokValid:
		tok = gfMint(l, gfPriv)
	case gfTokExpired:
		l.NotAfter = now.Add(-60 * 24 * time.Hour)
		tok = gfMint(l, gfPriv)
	case gfTokGrace:
		l.NotAfter = now.Add(-24 * time.Hour)
		tok = gfMint(l, gfPriv)
	case gfTokTampered:
		tok = gfMint(l, gfPriv)
		p, s, _ := strings.Cut(tok, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(p)
		raw = []byte(strings.Replace(string(raw), "Synthetic Co", "Forged Co!!!", 1))
		tok = base64.RawURLEncoding.EncodeToString(raw) + "." + s
	case gfTokForeign:
		_, other, _ := ed25519.GenerateKey(strings.NewReader(strings.Repeat("y", 64)))
		tok = gfMint(l, other)
	case gfTokUnknownKey:
		l.KeyID = "no-such-key"
		tok = gfMint(l, gfPriv)
	case gfTokWrongDep:
		l.DeploymentID = "dep-Z"
		tok = gfMint(l, gfPriv)
	case gfTokDepMatch:
		l.DeploymentID = "dep-A"
		tok = gfMint(l, gfPriv)
	case gfTokTruncated:
		tok = gfMint(l, gfPriv)
		tok = tok[:len(tok)/2]
	case gfTokRaw:
		sc.content = rest
		return sc
	case gfTokEmpty:
		return sc
	}
	ws := []string{" ", "\t", "\r\n", "\n"}
	pre, post := "", ""
	if len(rest) > 0 {
		pre, post = ws[int(rest[0])%4], ws[int(rest[len(rest)-1])%4]
	}
	sc.content = []byte(pre + tok + post)
	return sc
}

type gfDecision int

const (
	gfNone gfDecision = iota
	gfInvalid
	gfExpired
	gfOK
)

// gfDecide: independent restatement of the token format (see the header). keyTrusted says
// whether the registry in use trusts gfKeyID.
func gfDecide(content []byte, dep string, keyTrusted bool) (gfDecision, []string) {
	tok := strings.TrimSpace(string(content))
	if tok == "" {
		return gfNone, nil
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return gfInvalid, nil
	}
	enc := base64.RawURLEncoding.Strict()
	payload, err := enc.DecodeString(strings.TrimSpace(parts[0]))
	if err != nil {
		return gfInvalid, nil
	}
	sigs, err := enc.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return gfInvalid, nil
	}
	var set struct {
		Format     int `json:"format"`
		Signatures []struct {
			Alg   string `json:"alg"`
			KeyID string `json:"key_id"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if json.Unmarshal(sigs, &set, json.RejectUnknownMembers(true)) != nil || set.Format != 1 ||
		len(set.Signatures) == 0 || len(set.Signatures) > 4 {
		return gfInvalid, nil
	}
	verified, seen := false, map[string]bool{}
	for _, s := range set.Signatures {
		raw, derr := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if derr != nil || s.Sig == "" || s.Alg != "ed25519" || strings.TrimSpace(s.KeyID) == "" || seen[s.KeyID] {
			return gfInvalid, nil
		}
		seen[s.KeyID] = true
		if !keyTrusted || s.KeyID != gfKeyID {
			continue // a key the registry does not trust counts for nothing
		}
		if !ed25519.Verify(gfPriv.Public().(ed25519.PublicKey), payload, raw) {
			return gfInvalid, nil
		}
		verified = true
	}
	if !verified {
		return gfInvalid, nil
	}
	var l struct {
		Format       *int      `json:"format"`
		Features     []string  `json:"features"`
		IssuedAt     time.Time `json:"issued_at"`
		NotAfter     time.Time `json:"not_after"`
		DeploymentID string    `json:"deployment_id,omitempty"`
		MaxSeats     int       `json:"max_seats,omitempty"`
		Licensee     string    `json:"licensee"`
		Plan         string    `json:"plan"`
	}
	if json.Unmarshal(payload, &l, json.RejectUnknownMembers(true)) != nil || l.Format == nil || *l.Format != 1 ||
		strings.TrimSpace(l.Licensee) == "" || l.IssuedAt.IsZero() || l.NotAfter.IsZero() {
		return gfInvalid, nil
	}
	if l.DeploymentID != "" && (dep == "" || dep != l.DeploymentID) {
		return gfInvalid, nil
	}
	if time.Now().After(l.NotAfter.Add(14 * 24 * time.Hour)) {
		return gfExpired, nil
	}
	return gfOK, l.Features
}

func gfPlace(t testing.TB, sc gfScenario) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "license.tok")
	real := filepath.Join(dir, "real.tok")
	switch sc.file {
	case gfFileRegular:
		if err := os.WriteFile(p, sc.content, 0o600); err != nil {
			t.Fatal(err)
		}
	case gfFileSymlink:
		_ = os.WriteFile(real, sc.content, 0o600)
		_ = os.Symlink(real, p)
	case gfFileDangling:
		_ = os.Symlink(filepath.Join(dir, "nowhere"), p)
	case gfFileDir:
		_ = os.Mkdir(p, 0o750)
	case gfFileFIFO:
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
	}
	return p
}

type gfResult struct {
	token string
	st    license.Status
	has   map[string]bool
}

func gfBuild(sc gfScenario, path string) (gfResult, error) {
	type out struct {
		tok string
	}
	ch := make(chan out, 1)
	go func() { ch <- out{loadLicenseToken(path)} }()
	var token string
	select {
	case o := <-ch:
		token = o.tok
	case <-time.After(5 * time.Second):
		return gfResult{}, fmt.Errorf("G1/loadLicenseToken hung on file mode %d", sc.file)
	}
	var reg *trust.KeyRegistry
	switch sc.reg {
	case gfRegTrusted:
		reg = trust.NewRegistry()
		_ = reg.Add(trust.PurposeLicense, gfKeyID, gfPriv.Public().(ed25519.PublicKey))
	case gfRegEmpty:
		reg = trust.NewRegistry()
	}
	g := license.NewGate(token, reg, sc.dep, 0)
	r := gfResult{token: token, st: g.Status(), has: map[string]bool{}}
	for _, f := range []string{license.FeatureBilling, license.FeatureAirgapUpdates, "hostile-\x00-feature", ""} {
		r.has[f] = g.HasFeature(f)
	}
	return r, nil
}

// gfJudge returns a violation ("" if none).
func gfJudge(sc gfScenario, r gfResult) string {
	grants := r.st.Grants()
	anyHas := false
	for _, v := range r.has {
		anyHas = anyHas || v
	}
	if sc.file == gfFileMissing || sc.file == gfFileDir || sc.file == gfFileFIFO || sc.file == gfFileDangling {
		if r.token != "" || r.st.State != license.StateNone || grants || anyHas {
			return fmt.Sprintf("G1/unreadable-file-not-baseline token=%q state=%s grants=%v", r.token, r.st.State, grants)
		}
		return ""
	}
	keyTrusted := sc.reg == gfRegTrusted
	dec, want := gfDecide(sc.content, sc.dep, keyTrusted)
	if !grants {
		if len(r.st.Features) != 0 || anyHas {
			return "G3/features-without-grant"
		}
		if dec == gfOK && keyTrusted {
			return fmt.Sprintf("G4/valid-token-not-granted state=%s reason=%q", r.st.State, r.st.Reason)
		}
		return ""
	}
	if dec != gfOK || !keyTrusted {
		return fmt.Sprintf("G2/granted-without-verifiable-token decision=%d reg=%d state=%s", dec, sc.reg, r.st.State)
	}
	for _, f := range r.st.Features {
		if !slices.Contains(want, f) {
			return "G3/invented-feature " + f
		}
	}
	for f, has := range r.has {
		if has != slices.Contains(r.st.Features, f) {
			return fmt.Sprintf("G3/HasFeature(%q)=%v disagrees with Features %v", f, has, r.st.Features)
		}
	}
	return ""
}

func gfRun(t testing.TB, data []byte) (gfScenario, gfResult, string) {
	log.SetOutput(io.Discard)
	sc := gfDecode(data)
	p := gfPlace(t, sc)
	r, err := gfBuild(sc, p)
	if err != nil {
		return sc, r, err.Error()
	}
	return sc, r, gfJudge(sc, r)
}

func FuzzLicenseGateFile(f *testing.F) {
	for _, s := range [][]byte{
		{gfFileRegular, gfTokValid, gfRegTrusted, 0},
		{gfFileRegular, gfTokValid, gfRegTrusted, 1, 1, 2},
		{gfFileSymlink, gfTokValid, gfRegTrusted, 0},
		{gfFileRegular, gfTokValid, gfRegEmpty, 0},
		{gfFileRegular, gfTokValid, gfRegNil, 0},
		{gfFileRegular, gfTokExpired, gfRegTrusted, 0},
		{gfFileRegular, gfTokGrace, gfRegTrusted, 0},
		{gfFileRegular, gfTokTampered, gfRegTrusted, 0},
		{gfFileRegular, gfTokForeign, gfRegTrusted, 0},
		{gfFileRegular, gfTokUnknownKey, gfRegTrusted, 0},
		{gfFileRegular, gfTokWrongDep, gfRegTrusted, 1},
		{gfFileRegular, gfTokDepMatch, gfRegTrusted, 1},
		{gfFileRegular, gfTokDepMatch, gfRegTrusted, 0},
		{gfFileRegular, gfTokTruncated, gfRegTrusted, 0},
		{gfFileRegular, gfTokRaw, gfRegTrusted, 0, 'a', '.', 'b'},
		{gfFileRegular, gfTokEmpty, gfRegTrusted, 0},
		{gfFileMissing, gfTokValid, gfRegTrusted, 0},
		{gfFileDir, gfTokValid, gfRegTrusted, 0},
		{gfFileFIFO, gfTokValid, gfRegTrusted, 0},
		{gfFileDangling, gfTokValid, gfRegTrusted, 0},
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		sc, r, v := gfRun(t, data)
		if v != "" {
			t.Fatalf("%s\nscenario file=%d tok=%d reg=%d dep=%q\ncontent=%q state=%s reason=%q", v, sc.file, sc.tok, sc.reg, sc.dep, sc.content, r.st.State, r.st.Reason)
		}
	})
}

// TestLicenseGateFile_Control: liveness and the unconditional refusals, so the oracles do
// not guard a gate that denies (or grants) everything.
func TestLicenseGateFile_Control(t *testing.T) {
	_, r, v := gfRun(t, []byte{gfFileRegular, gfTokValid, gfRegTrusted, 0})
	if v != "" || !r.st.Grants() || !r.has[license.FeatureBilling] {
		t.Fatalf("valid token must grant billing: viol=%q state=%s", v, r.st.State)
	}
	_, r, v = gfRun(t, []byte{gfFileRegular, gfTokTampered, gfRegTrusted, 0})
	if v != "" || r.st.Grants() || r.st.State != license.StateInvalid {
		t.Fatalf("tampered token must be invalid: viol=%q state=%s", v, r.st.State)
	}
	_, r, v = gfRun(t, []byte{gfFileMissing, gfTokValid, gfRegTrusted, 0})
	if v != "" || r.st.State != license.StateNone {
		t.Fatalf("missing file must be baseline: viol=%q state=%s", v, r.st.State)
	}
	var nilGate *license.Gate
	if nilGate.HasFeature(license.FeatureBilling) || nilGate.Status().Grants() {
		t.Fatal("G5: nil gate grants")
	}
}

// TestLicenseGateFile_RedProof: each oracle must go red against a deliberately wrong result.
func TestLicenseGateFile_RedProof(t *testing.T) {
	grant := func(r gfResult) gfResult {
		r.st = license.Status{State: license.StateActive, Features: []string{license.FeatureBilling}}
		r.has = map[string]bool{license.FeatureBilling: true}
		return r
	}
	good := func(data []byte) (gfScenario, gfResult) {
		sc, r, v := gfRun(t, data)
		if v != "" {
			t.Fatalf("baseline case %v not green: %s", data, v)
		}
		return sc, r
	}
	cases := []struct {
		name, want string
		data       []byte
		mut        func(r gfResult) gfResult
	}{
		{"G1 missing file grants", "G1/", []byte{gfFileMissing, gfTokValid, gfRegTrusted, 0}, grant},
		{"G1 directory yields a token", "G1/", []byte{gfFileDir, gfTokValid, gfRegTrusted, 0}, func(r gfResult) gfResult { r.token = "x"; return r }},
		{"G2 tampered grants", "G2/", []byte{gfFileRegular, gfTokTampered, gfRegTrusted, 0}, grant},
		{"G2 nil registry grants", "G2/", []byte{gfFileRegular, gfTokValid, gfRegNil, 0}, grant},
		{"G2 empty registry grants", "G2/", []byte{gfFileRegular, gfTokValid, gfRegEmpty, 0}, grant},
		{"G2 expired grants", "G2/", []byte{gfFileRegular, gfTokExpired, gfRegTrusted, 0}, grant},
		{"G2 deployment mismatch grants", "G2/", []byte{gfFileRegular, gfTokWrongDep, gfRegTrusted, 1}, grant},
		{"G2 empty file grants", "G2/", []byte{gfFileRegular, gfTokEmpty, gfRegTrusted, 0}, grant},
		{"G3 feature without grant", "G3/", []byte{gfFileRegular, gfTokTampered, gfRegTrusted, 0}, func(r gfResult) gfResult { r.st.Features = []string{"billing"}; return r }},
		{"G3 invented feature", "G3/", []byte{gfFileRegular, gfTokValid, gfRegTrusted, 0}, func(r gfResult) gfResult { r.st.Features = append(r.st.Features, "invented"); return r }},
		{"G3 HasFeature disagrees", "G3/", []byte{gfFileRegular, gfTokValid, gfRegTrusted, 0}, func(r gfResult) gfResult { r.has["hostile-\x00-feature"] = true; return r }},
		{"G4 valid token denied", "G4/", []byte{gfFileRegular, gfTokValid, gfRegTrusted, 0}, func(r gfResult) gfResult {
			r.st = license.Status{State: license.StateInvalid}
			r.has = map[string]bool{}
			return r
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sc, r := good(c.data)
			if v := gfJudge(sc, c.mut(r)); !strings.HasPrefix(v, c.want) {
				t.Fatalf("oracle did not go red: %q want prefix %q", v, c.want)
			}
		})
	}
}
