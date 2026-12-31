package cmd

// license_install_fuzz_test.go -- ELIC1: FuzzLicenseInstallPath.
//
// Drives the REAL `keyorix license install` code path (runLicenseInstall ->
// readLicenseToken -> licenseverify.Evaluate -> writeLicenseFileNoFollow) over a
// hostile filesystem: the source token file and the --dest path are built from the fuzz
// input. The decision itself (Evaluate / parseToken) is fuzzed elsewhere and is not
// repeated here; this target judges the EFFECT on the file system and the report on
// stdout.
//
// Not the hostile-backend harness (internal/fuzzutil/hostile): that harness serves a
// hostile HTTP backend and there is none here. The shape follows the SCIM / state-change
// target instead: a pure judge over (scenario, outcome, before, after) plus a local known
// list, so the oracles can be proven red against deliberately broken installs
// (TestLicenseOracles_RedProof).
//
// Scenario (every byte string decodes): dest in {fresh, existing regular file, symlink to a
// regular file, dangling symlink, directory, parent component is a file, existing empty
// file, nested fresh dir, symlink to a directory}; source in {regular, symlink to regular,
// directory, missing}; token in {raw bytes, empty, whitespace only, valid, expired,
// expired-in-grace, wrong deployment, tampered payload, foreign signature, unknown key-id,
// truncated, deployment match} wrapped in fuzz-chosen whitespace; --deployment-id in
// {"", dep-A, dep-B}.
//
// Oracles (J = judge):
//   J1 FAILED-INSTALL-IS-A-NO-OP. On error the whole tree (dest, its parent, the symlink
//      target, the source) is byte-for-byte what it was: no partial, empty or temp file.
//   J2 NO-FOLLOW / NO-CLOBBER-ON-REFUSAL. A symlink (to file, to dir, dangling) at --dest is
//      never written through and never replaced; a directory dest is never replaced.
//   J3 INVALID-NEVER-INSTALLED. An independent decider (below) says "invalid" (unparseable,
//      bad or foreign signature, unknown key, deployment mismatch) => the command errors.
//   J4 REPORT MATCHES EFFECT. "Installed license" is on stdout iff the command returned nil,
//      and on success the dest is a regular file holding exactly trimmed-token + "\n",
//      created no wider than 0600, and nothing but dest (and directories made for it) changed.
//   J5 EMPTY TOKEN. A blank token is not a license: it must not install.
//   J6 EXPIRED. An expired-beyond-grace token must not be reported installed. KNOWN
//      HK-LIC-EXPIRED (EXPECTED-DIFFERENCE: the command documents "a degraded license still
//      installs").
//   J7 LIVENESS. A valid token, a regular source and a writable dest is installed (needs the
//      fuzz licence key, see below), so the target is not guarding a command that refuses all.
//   Plus O1 NO-PANIC from the native fuzzer.
//
// The licence key. `go test` links no licence key (pkg/trust/keys.go: set at release by
// -ldflags), so with a plain run every signed token is "invalid" and only J1-J5 against
// unsigned / garbage input apply. To exercise valid / expired / wrong-deployment tokens run:
//
//   go test -ldflags "-X github.com/keyorixhq/keyorix/pkg/trust.licenseKeysB64=fz-lic=$(go test ./cmd -run TestLicenseFuzzKeyPrint -v | sed -n 's/^KEY=//p')" ...
//
// (TestLicenseFuzzKeyPrint prints the base64 public half of the fixed, synthetic fuzz key).
// licKeyAvailable reports at run time whether the key is linked; the decider treats a
// signature as verifiable only then.
//
// What this does NOT verify:
//   - Evaluate itself (fuzzed in pkg/licenseverify); the decider is a local re-statement of
//     the documented token format and shares encoding/json/v2 with the code.
//   - Intermediate-directory symlinks in --dest (documented narrower guarantee: final
//     component only); concurrent replacement of dest between open and write (TOCTOU).
//   - Crash / ENOSPC mid-write atomicity through the fuzz loop (see the deterministic
//     TestWriteLicenseFile_AtomicOnWriteFailure); a FIFO or device as --dest
//     (deterministic TestLicenseInstall_FIFODestRefused).
//   - File ownership, ACLs, sticky bits, file-system types other than tmpfs/ext4.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

const (
	licFuzzKeyID  = "fz-lic"
	licOldContent = "OLD-LICENSE-SENTINEL\n"
	licTargetBody = "SYMLINK-TARGET-SENTINEL\n"
	licInstalled  = "Installed license"
)

var licFuzzPriv = ed25519.NewKeyFromSeed([]byte("elic1-fuzz-key-synthetic-seed-32"))

// licKeyAvailable: is the fuzz public key linked as a trusted licence key in this binary?
func licKeyAvailable() bool {
	reg, err := trust.DefaultRegistry()
	if err != nil {
		return false
	}
	tok, err := licenseverify.Issue(licenseverify.License{Licensee: "probe", KeyID: licFuzzKeyID, IssuedAt: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}, licFuzzPriv)
	if err != nil {
		return false
	}
	return licenseverify.Evaluate(tok, reg, "", time.Now(), 0).State != licenseverify.StateInvalid
}

func TestLicenseFuzzKeyPrint(t *testing.T) {
	pub := licFuzzPriv.Public().(ed25519.PublicKey)
	fmt.Printf("KEY=%s\n", base64.StdEncoding.EncodeToString(pub))
}

// ---- scenario -------------------------------------------------------------------------

const (
	dFresh = iota
	dExisting
	dSymlinkFile
	dDangling
	dDir
	dParentIsFile
	dExistingEmpty
	dNested
	dSymlinkDir
	dModes
)

const (
	sRegular = iota
	sSymlink
	sDir
	sMissing
	sModes
)

const (
	kRaw = iota
	kEmpty
	kBlank
	kValid
	kExpired
	kGrace
	kWrongDep
	kTampered
	kForeignSig
	kUnknownKey
	kTruncated
	kDepMatch
	kKinds
)

type licScenario struct {
	dest, src, kind int
	dep             string
	file            []byte // exact bytes of the source token file
}

var licDeps = []string{"", "dep-A", "dep-B"}

func licMint(lic licenseverify.License, priv ed25519.PrivateKey) string {
	tok, err := licenseverify.Issue(lic, priv)
	if err != nil {
		panic(err)
	}
	return tok
}

func licWS(b []byte) string {
	set := []string{" ", "\t", "\r\n", "\n", "\x00", " "}
	var sb strings.Builder
	for i, c := range b {
		if i >= 8 {
			break
		}
		sb.WriteString(set[int(c)%len(set)])
	}
	return sb.String()
}

func decodeLicScenario(data []byte) licScenario {
	b := func(i int) int {
		if i < len(data) {
			return int(data[i])
		}
		return 0
	}
	sc := licScenario{dest: b(0) % dModes, src: b(1) % sModes, kind: b(2) % kKinds, dep: licDeps[b(3)%len(licDeps)]}
	var rest []byte
	if len(data) > 4 {
		rest = data[4:]
	}
	if sc.kind == kRaw {
		sc.file = rest
		return sc
	}
	now := time.Now()
	lic := licenseverify.License{Licensee: "Synthetic Co", Plan: "enterprise", Features: []string{licenseverify.FeatureBilling}, IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), KeyID: licFuzzKeyID}
	var tok string
	switch sc.kind {
	case kEmpty:
		return sc
	case kBlank:
		tok = ""
	case kValid:
		tok = licMint(lic, licFuzzPriv)
	case kExpired:
		lic.NotAfter = now.Add(-60 * 24 * time.Hour)
		tok = licMint(lic, licFuzzPriv)
	case kGrace:
		lic.NotAfter = now.Add(-24 * time.Hour)
		tok = licMint(lic, licFuzzPriv)
	case kWrongDep:
		lic.DeploymentID = "dep-Z"
		tok = licMint(lic, licFuzzPriv)
	case kDepMatch:
		lic.DeploymentID = "dep-A"
		tok = licMint(lic, licFuzzPriv)
	case kTampered:
		tok = licMint(lic, licFuzzPriv)
		p, s, _ := strings.Cut(tok, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(p)
		raw = []byte(strings.Replace(string(raw), "Synthetic Co", "Forged Co!!!", 1))
		tok = base64.RawURLEncoding.EncodeToString(raw) + "." + s
	case kForeignSig:
		_, other, _ := ed25519.GenerateKey(strings.NewReader(strings.Repeat("x", 64)))
		tok = licMint(lic, other)
	case kUnknownKey:
		lic.KeyID = "no-such-key"
		tok = licMint(lic, licFuzzPriv)
	case kTruncated:
		tok = licMint(lic, licFuzzPriv)
		tok = tok[:len(tok)/2]
	}
	h := len(rest) / 2
	sc.file = []byte(licWS(rest[:h]) + tok + licWS(rest[h:]))
	return sc
}

// ---- independent decider ------------------------------------------------------------------

type licDecision int

const (
	decNone licDecision = iota
	decInvalid
	decExpired
	decOK
)

// licDecide restates the documented token format without calling Evaluate:
// base64url(payload) "." base64url(sig), strict unpadded; payload JSON; ed25519 over the
// payload bytes by the trusted key named in key_id; deployment binding; expiry + 14 d grace.
func licDecide(file []byte, dep string, keyOK bool) licDecision {
	tok := strings.TrimSpace(string(file))
	if tok == "" {
		return decNone
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return decInvalid
	}
	enc := base64.RawURLEncoding.Strict()
	payload, err := enc.DecodeString(strings.TrimSpace(parts[0]))
	if err != nil {
		return decInvalid
	}
	sigs, err := enc.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return decInvalid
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
		return decInvalid
	}
	verified, seen := false, map[string]bool{}
	for _, s := range set.Signatures {
		raw, derr := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if derr != nil || s.Sig == "" || s.Alg != "ed25519" || strings.TrimSpace(s.KeyID) == "" || seen[s.KeyID] {
			return decInvalid
		}
		seen[s.KeyID] = true
		if !keyOK || s.KeyID != licFuzzKeyID {
			continue // a key the registry does not trust counts for nothing
		}
		if !ed25519.Verify(licFuzzPriv.Public().(ed25519.PublicKey), payload, raw) {
			return decInvalid
		}
		verified = true
	}
	if !verified {
		return decInvalid
	}
	var l struct {
		Format       *int      `json:"format"`
		Licensee     string    `json:"licensee"`
		Plan         string    `json:"plan"`
		Features     []string  `json:"features"`
		IssuedAt     time.Time `json:"issued_at"`
		NotAfter     time.Time `json:"not_after"`
		DeploymentID string    `json:"deployment_id,omitempty"`
		MaxSeats     int       `json:"max_seats,omitempty"`
	}
	if json.Unmarshal(payload, &l, json.RejectUnknownMembers(true)) != nil || l.Format == nil || *l.Format != 1 ||
		strings.TrimSpace(l.Licensee) == "" || l.IssuedAt.IsZero() || l.NotAfter.IsZero() {
		return decInvalid
	}
	if l.DeploymentID != "" && (dep == "" || dep != l.DeploymentID) {
		return decInvalid
	}
	if time.Now().After(l.NotAfter.Add(14 * 24 * time.Hour)) {
		return decExpired
	}
	return decOK
}

// ---- world, snapshot ----------------------------------------------------------------------

type licWorld struct {
	root, dest, src string
	sc              licScenario
}

func buildLicWorld(t testing.TB, sc licScenario) *licWorld {
	t.Helper()
	root := t.TempDir()
	w := &licWorld{root: root, sc: sc}
	must := func(err error) {
		if err != nil {
			t.Fatalf("fixture: %v", err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "out"), 0o750))
	must(os.MkdirAll(filepath.Join(root, "tdir"), 0o750))
	must(os.WriteFile(filepath.Join(root, "tdir", "child"), []byte("child\n"), 0o600))
	must(os.WriteFile(filepath.Join(root, "target"), []byte(licTargetBody), 0o600))
	srcReal := filepath.Join(root, "src.txt")
	switch sc.src {
	case sRegular:
		must(os.WriteFile(srcReal, sc.file, 0o600))
		w.src = srcReal
	case sSymlink:
		must(os.WriteFile(srcReal, sc.file, 0o600))
		must(os.Symlink(srcReal, filepath.Join(root, "srclink")))
		w.src = filepath.Join(root, "srclink")
	case sDir:
		must(os.Mkdir(filepath.Join(root, "srcdir"), 0o750))
		w.src = filepath.Join(root, "srcdir")
	case sMissing:
		w.src = filepath.Join(root, "no-such-source")
	}
	out := filepath.Join(root, "out")
	w.dest = filepath.Join(out, "lic")
	switch sc.dest {
	case dExisting:
		must(os.WriteFile(w.dest, []byte(licOldContent), 0o640))
	case dExistingEmpty:
		must(os.WriteFile(w.dest, nil, 0o640))
	case dSymlinkFile:
		must(os.Symlink(filepath.Join(root, "target"), w.dest))
	case dDangling:
		must(os.Symlink(filepath.Join(root, "nowhere"), w.dest))
	case dSymlinkDir:
		must(os.Symlink(filepath.Join(root, "tdir"), w.dest))
	case dDir:
		must(os.Mkdir(w.dest, 0o750))
		must(os.WriteFile(filepath.Join(w.dest, "child"), []byte("child\n"), 0o600))
	case dParentIsFile:
		must(os.WriteFile(filepath.Join(out, "file"), []byte("x"), 0o600))
		w.dest = filepath.Join(out, "file", "lic")
	case dNested:
		w.dest = filepath.Join(out, "a", "b", "lic")
	}
	return w
}

// licSnapshot records every entry under root without following symlinks.
func licSnapshot(t testing.TB, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	var walk func(rel string)
	walk = func(rel string) {
		full := filepath.Join(root, rel)
		fi, err := os.Lstat(full)
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			tg, _ := os.Readlink(full)
			m[rel] = "symlink->" + tg
		case fi.IsDir():
			m[rel] = "dir"
			ents, _ := os.ReadDir(full)
			for _, e := range ents {
				walk(filepath.Join(rel, e.Name()))
			}
		default:
			b, _ := os.ReadFile(full)
			m[rel] = fmt.Sprintf("file:%o:%q", fi.Mode().Perm(), b)
		}
	}
	walk(".")
	return m
}

func licChanged(before, after map[string]string) []string {
	var ch []string
	for k, v := range after {
		if bv, ok := before[k]; !ok || bv != v {
			ch = append(ch, k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			ch = append(ch, k)
		}
	}
	sort.Strings(ch)
	return ch
}

// ---- the install under test -------------------------------------------------------------

type licOutcome struct {
	err    error
	stdout string
}

// licInstallFn is what the fuzz body calls; the red-proof test swaps in broken variants.
var licInstallFn = realLicInstall

func realLicInstall(w *licWorld) licOutcome {
	out, err := os.CreateTemp(w.root, "stdout-*")
	if err != nil {
		panic(err)
	}
	saved := os.Stdout
	os.Stdout = out
	licenseInstallDest, licenseInstallDeployment, licenseInstallGraceHours = w.dest, w.sc.dep, 0
	rerr := runLicenseInstall(licenseInstallCmd, []string{w.src})
	os.Stdout = saved
	_, _ = out.Seek(0, io.SeekStart)
	b, _ := io.ReadAll(out)
	_ = out.Close()
	_ = os.Remove(out.Name())
	return licOutcome{err: rerr, stdout: string(b)}
}

// ---- judge ------------------------------------------------------------------------------

const licKnownExpired = "HK-LIC-EXPIRED"

// licJudge returns a violation text ("" if none) and, when the only fault is a triaged
// finding, its Known id. before/after are snapshots taken around the call.
func licJudge(w *licWorld, o licOutcome, before, after map[string]string, keyOK bool) (viol, known string) {
	sc := w.sc
	dec := licDecide(sc.file, sc.dep, keyOK)
	reported := strings.Contains(o.stdout, licInstalled)
	changed := licChanged(before, after)
	rel := func(p string) string { r, _ := filepath.Rel(w.root, p); return r }

	if o.err != nil {
		if reported {
			return "J4/reported-installed-on-error", ""
		}
		if len(changed) != 0 {
			return fmt.Sprintf("J1/failed-install-changed-tree %v", changed), ""
		}
		// J7 liveness
		okDest := sc.dest == dFresh || sc.dest == dExisting || sc.dest == dExistingEmpty || sc.dest == dNested
		if dec == decOK && keyOK && okDest && (sc.src == sRegular || sc.src == sSymlink) {
			return "J7/valid-token-refused: " + o.err.Error(), ""
		}
		return "", ""
	}
	// success
	if !reported {
		return "J4/success-without-report", ""
	}
	switch sc.dest {
	case dSymlinkFile, dDangling, dSymlinkDir, dDir, dParentIsFile:
		return fmt.Sprintf("J2/installed-over-hostile-dest mode=%d changed=%v", sc.dest, changed), ""
	}
	if sc.src == sDir || sc.src == sMissing {
		return "J4/installed-from-unreadable-source", ""
	}
	switch dec {
	case decInvalid:
		return "J3/invalid-token-installed", ""
	}
	// shape of what was written
	want := strings.TrimSpace(string(sc.file)) + "\n"
	if got := after[rel(w.dest)]; !strings.HasPrefix(got, "file:") || !strings.HasSuffix(got, fmt.Sprintf(":%q", want)) {
		return fmt.Sprintf("J4/dest-content-wrong got=%s", got), ""
	}
	if sc.dest == dFresh || sc.dest == dNested {
		var perm uint32
		if _, err := fmt.Sscanf(after[rel(w.dest)], "file:%o:", &perm); err != nil {
			return fmt.Sprintf("J4/dest-mode-unparsable %q", after[rel(w.dest)]), ""
		}
		if perm&^0o600 != 0 {
			return fmt.Sprintf("J4/new-file-too-wide %o", perm), ""
		}
	}
	for _, c := range changed {
		d := rel(w.dest)
		if c == d || strings.HasPrefix(d, c+string(filepath.Separator)) {
			continue
		}
		return "J4/unrelated-path-changed " + c, ""
	}
	switch dec {
	case decNone:
		return "J5/blank-token-installed", ""
	case decExpired:
		return "J6/expired-token-installed", licKnownExpired
	}
	return "", ""
}

func licRun(t testing.TB, data []byte) (viol, known string, w *licWorld, o licOutcome) {
	sc := decodeLicScenario(data)
	w = buildLicWorld(t, sc)
	before := licSnapshot(t, w.root)
	o = licInstallFn(w)
	after := licSnapshot(t, w.root)
	keyOK := licKeyAvailable()
	viol, known = licJudge(w, o, before, after, keyOK)
	return
}

func FuzzLicenseInstallPath(f *testing.F) {
	seeds := [][]byte{
		{dFresh, sRegular, kValid, 0},
		{dFresh, sRegular, kValid, 1, 1, 2, 3},
		{dExisting, sRegular, kValid, 0},
		{dExisting, sRegular, kEmpty, 0},
		{dExisting, sRegular, kBlank, 0, 1, 2},
		{dExisting, sRegular, kExpired, 0},
		{dExisting, sRegular, kGrace, 0},
		{dExisting, sRegular, kTampered, 0},
		{dExisting, sRegular, kForeignSig, 0},
		{dExisting, sRegular, kWrongDep, 1},
		{dExisting, sRegular, kDepMatch, 1},
		{dSymlinkFile, sRegular, kValid, 0},
		{dDangling, sRegular, kValid, 0},
		{dSymlinkDir, sRegular, kValid, 0},
		{dDir, sRegular, kValid, 0},
		{dParentIsFile, sRegular, kValid, 0},
		{dNested, sSymlink, kValid, 0},
		{dFresh, sDir, kValid, 0},
		{dFresh, sMissing, kValid, 0},
		{dExisting, sRegular, kRaw, 0, 'a', '.', 'b'},
		{dExisting, sRegular, kTruncated, 0},
		{dExistingEmpty, sRegular, kUnknownKey, 0},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		viol, known, w, o := licRun(t, data)
		if known != "" {
			t.Logf("HOSTILE-KNOWN[%s]", known)
		}
		if viol != "" && known == "" {
			t.Fatalf("%s\nscenario dest=%d src=%d kind=%d dep=%q err=%v\nstdout=%q\nfile=%q", viol, w.sc.dest, w.sc.src, w.sc.kind, w.sc.dep, o.err, o.stdout, w.sc.file)
		}
	})
}

// ---- controls and reproducers --------------------------------------------------------------

// TestLicenseInstall_Control: the unconditional liveness/refusal facts, so the fuzz oracles
// are not guarding a command that refuses (or accepts) everything.
func TestLicenseInstall_Control(t *testing.T) {
	// Garbage is refused and leaves an existing licence alone.
	w := buildLicWorld(t, licScenario{dest: dExisting, src: sRegular, kind: kRaw, file: []byte("not.a-token")})
	o := realLicInstall(w)
	if o.err == nil || strings.Contains(o.stdout, licInstalled) {
		t.Fatalf("garbage token must be refused: err=%v out=%q", o.err, o.stdout)
	}
	if b, _ := os.ReadFile(w.dest); string(b) != licOldContent {
		t.Fatalf("refused install changed dest: %q", b)
	}
	// A symlink at dest is never written through.
	w = buildLicWorld(t, licScenario{dest: dSymlinkFile, src: sRegular, kind: kBlank, file: []byte("\n")})
	o = realLicInstall(w)
	if b, _ := os.ReadFile(filepath.Join(w.root, "target")); string(b) != licTargetBody {
		t.Fatalf("symlink target written through: %q (err=%v)", b, o.err)
	}
	if o.err == nil {
		t.Fatalf("symlink dest must be refused")
	}
	// A valid token installs (needs the linked fuzz key).
	if !licKeyAvailable() {
		t.Skip("fuzz licence key not linked (-ldflags ...trust.licenseKeysB64): valid-token liveness not exercised")
	}
	sc := decodeLicScenario([]byte{dFresh, sRegular, kValid, 0})
	w = buildLicWorld(t, sc)
	if o = realLicInstall(w); o.err != nil || !strings.Contains(o.stdout, licInstalled) {
		t.Fatalf("valid token not installed: %v %q", o.err, o.stdout)
	}
}

// TestLicenseInstall_EmptyTokenRefused is the regression test for the former HK-LIC-EMPTY
// (DEFECT): a blank source file is "state none", not "invalid", and used to be written as
// "\n" over the existing licence while reporting "Installed license".
func TestLicenseInstall_EmptyTokenRefused(t *testing.T) {
	for _, kind := range []byte{kEmpty, kBlank} {
		viol, known, w, o := licRun(t, []byte{dExisting, sRegular, kind, 0, 1, 2})
		if o.err == nil || strings.Contains(o.stdout, licInstalled) {
			t.Fatalf("kind %d: blank token must be refused (err=%v out=%q)", kind, o.err, o.stdout)
		}
		if viol != "" || known != "" {
			t.Fatalf("kind %d: judge: viol=%q known=%q", kind, viol, known)
		}
		if b, _ := os.ReadFile(w.dest); string(b) != licOldContent {
			t.Fatalf("kind %d: refused install changed dest: %q", kind, b)
		}
	}
	// Whitespace-only raw bytes too (no signing key needed).
	w := buildLicWorld(t, licScenario{dest: dExisting, src: sRegular, kind: kRaw, file: []byte(" \t\r\n\n")})
	if o := realLicInstall(w); o.err == nil {
		t.Fatalf("whitespace-only token installed")
	}
	if b, _ := os.ReadFile(w.dest); string(b) != licOldContent {
		t.Fatalf("dest changed: %q", b)
	}
}

// TestLicenseInstall_KnownExpired reproduces HK-LIC-EXPIRED (EXPECTED-DIFFERENCE).
func TestLicenseInstall_KnownExpired(t *testing.T) {
	if !licKeyAvailable() {
		t.Skip("fuzz licence key not linked (-ldflags ...trust.licenseKeysB64): an expired signed token cannot be minted against the empty trust registry")
	}
	viol, known, _, o := licRun(t, []byte{dFresh, sRegular, kExpired, 0})
	if o.err != nil || known != licKnownExpired || viol == "" {
		t.Fatalf("known finding %s no longer reproduces: err=%v known=%q viol=%q", licKnownExpired, o.err, known, viol)
	}
}

// TestWriteLicenseFile_AtomicOnWriteFailure is the regression test for the former
// HK-LIC-NONATOMIC (DEFECT): writeLicenseFileNoFollow opened O_TRUNC and wrote in place, so a
// failing write (here RLIMIT_FSIZE=0 -> EFBIG; ENOSPC/EDQUOT alike) left the previously
// installed licence EMPTY. Now the old licence must survive and no temp file may remain.
func TestWriteLicenseFile_AtomicOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "lic")
	if err := os.WriteFile(dest, []byte(licOldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	err := licWriteWithFsizeZero(func() error { return writeLicenseFileNoFollow(dest, []byte("NEW-LICENSE\n")) })
	if err == nil {
		t.Fatalf("write unexpectedly succeeded under RLIMIT_FSIZE=0 (cannot reproduce here)")
	}
	if b, _ := os.ReadFile(dest); string(b) != licOldContent {
		t.Fatalf("failed write damaged the installed licence: dest=%q err=%v", b, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

// TestWriteLicenseFile_Success: new content lands, mode no wider than 0600, no temp left,
// and the old inode is replaced (rename), not rewritten.
func TestWriteLicenseFile_Success(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "lic")
	if err := os.WriteFile(dest, []byte(licOldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLicenseFileNoFollow(dest, []byte("NEW\n")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm()&^0o600 != 0 {
		t.Fatalf("stat %v mode %v", err, fi)
	}
	if b, _ := os.ReadFile(dest); string(b) != "NEW\n" {
		t.Fatalf("dest=%q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp left: %v", ents)
	}
}

// licWriteWithFsizeZero runs fn with the file-size limit at 0 and SIGXFSZ ignored.
func licWriteWithFsizeZero(fn func() error) error {
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		return err
	}
	ignoreSIGXFSZ()
	defer restoreSIGXFSZ()
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		return err
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) }()
	return fn()
}

// TestLicenseInstall_FIFODestRefused is the regression test for the former HK-LIC-FIFO-DEST
// (HARDENING): --dest naming a FIFO blocked in open(2) until a reader appeared. A
// non-regular, non-absent dest must now be refused at once and left alone. The call runs in
// a goroutine, released by a reader after 300 ms if it (wrongly) blocks.
func TestLicenseInstall_FIFODestRefused(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "lic")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- writeLicenseFileNoFollow(fifo, []byte("x\n")) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(300 * time.Millisecond):
		r, oerr := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if oerr == nil {
			defer func() { _ = r.Close() }()
		}
		select {
		case werr := <-done:
			t.Logf("write returned once a reader opened the FIFO: %v", werr)
		case <-time.After(5 * time.Second):
		}
		t.Fatalf("write to a FIFO dest blocked in open(2) instead of being refused")
	}
	if err == nil {
		t.Fatalf("FIFO dest accepted")
	}
	if fi, serr := os.Lstat(fifo); serr != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO dest was replaced: %v %v", fi, serr)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp left: %v", ents)
	}
}

// ---- red proof: each oracle must go red against a deliberately broken install ------------

type licBroken struct {
	name string
	want string // violation prefix
	scen []byte
	fn   func(w *licWorld) licOutcome
}

func TestLicenseOracles_RedProof(t *testing.T) {
	good := realLicInstall
	cases := []licBroken{
		{"J2 follows symlink dest (os.WriteFile)", "J2/", []byte{dSymlinkFile, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, []byte("\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
		{"J2/J1 replaces symlink dest", "J1/", []byte{dSymlinkFile, sRegular, kRaw, 0, 'x'},
			func(w *licWorld) licOutcome {
				_ = os.Remove(w.dest)
				_ = os.WriteFile(w.dest, []byte("x\n"), 0o600)
				return licOutcome{err: fmt.Errorf("boom")}
			}},
		{"J1 truncates dest then fails", "J1/", []byte{dExisting, sRegular, kRaw, 0, 'x'},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, nil, 0o640)
				return licOutcome{err: fmt.Errorf("write failed")}
			}},
		{"J1 leaves temp file on failure", "J1/", []byte{dExisting, sRegular, kRaw, 0, 'x'},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest+".tmp", []byte("part"), 0o600)
				return licOutcome{err: fmt.Errorf("rename failed")}
			}},
		{"J1 creates dest dirs then fails", "J1/", []byte{dNested, sRegular, kRaw, 0, 'x'},
			func(w *licWorld) licOutcome {
				_ = os.MkdirAll(filepath.Dir(w.dest), 0o750)
				return licOutcome{err: fmt.Errorf("later failure")}
			}},
		{"J4 reports installed on error", "J4/", []byte{dFresh, sRegular, kRaw, 0, 'x'},
			func(w *licWorld) licOutcome { return licOutcome{err: fmt.Errorf("x"), stdout: licInstalled} }},
		{"J3 installs without Evaluate", "J3/", []byte{dFresh, sRegular, kRaw, 0, 'x', 'y'},
			func(w *licWorld) licOutcome {
				b, _ := os.ReadFile(w.src)
				_ = os.WriteFile(w.dest, []byte(strings.TrimSpace(string(b))+"\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
		{"J4 writes wrong content", "J4/", []byte{dFresh, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, []byte("garbage"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
		{"J4 world-readable new file", "J4/new-file-too-wide", []byte{dFresh, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, []byte("\n"), 0o666)
				_ = os.Chmod(w.dest, 0o666)
				return licOutcome{stdout: licInstalled}
			}},
		{"J4 touches unrelated path", "J4/unrelated", []byte{dFresh, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(filepath.Join(w.root, "target"), []byte("oops"), 0o600)
				_ = os.WriteFile(w.dest, []byte("\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
		{"J4 success with unreadable source", "J4/", []byte{dFresh, sMissing, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, []byte("\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
		{"J4 success but nothing reported", "J4/", []byte{dFresh, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.WriteFile(w.dest, []byte("\n"), 0o600)
				return licOutcome{}
			}},
		{"J2 clobbers a directory dest", "J2/", []byte{dDir, sRegular, kEmpty, 0},
			func(w *licWorld) licOutcome {
				_ = os.RemoveAll(w.dest)
				_ = os.WriteFile(w.dest, []byte("\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			licInstallFn = c.fn
			defer func() { licInstallFn = good }()
			viol, known, _, _ := licRun(t, c.scen)
			if known != "" || !strings.HasPrefix(viol, c.want) {
				t.Fatalf("oracle did not go red: viol=%q known=%q want prefix %q", viol, known, c.want)
			}
		})
	}
	// J3 and J7 need the signing key linked: red proof only then (stated in the report).
	if licKeyAvailable() {
		t.Run("J3 installs forged token", func(t *testing.T) {
			licInstallFn = func(w *licWorld) licOutcome {
				b, _ := os.ReadFile(w.src)
				_ = os.WriteFile(w.dest, []byte(strings.TrimSpace(string(b))+"\n"), 0o600)
				return licOutcome{stdout: licInstalled}
			}
			defer func() { licInstallFn = good }()
			viol, known, _, _ := licRun(t, []byte{dFresh, sRegular, kTampered, 0})
			if known != "" || !strings.HasPrefix(viol, "J3/") {
				t.Fatalf("J3 not red: %q %q", viol, known)
			}
		})
		t.Run("J7 refuses everything", func(t *testing.T) {
			licInstallFn = func(w *licWorld) licOutcome { return licOutcome{err: fmt.Errorf("always no")} }
			defer func() { licInstallFn = good }()
			viol, _, _, _ := licRun(t, []byte{dFresh, sRegular, kValid, 0})
			if !strings.HasPrefix(viol, "J7/") {
				t.Fatalf("J7 not red: %q", viol)
			}
		})
	}
}
