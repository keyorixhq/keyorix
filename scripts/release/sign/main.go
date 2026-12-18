// Command keyorix-sign is the offline signing tool of the release chain (finding T-18): the trust
// key custodian runs it on the offline machine to sign an update bundle, a license token, or the
// key-ceremony probes the RC gate verifies (docs/operations/trust-key-custody.md, "Signing").
//
// Build it on a connected machine from the reviewed commit with scripts/release/sign/build.sh. That
// embeds deploy/trust/update.pub and license.pub of the commit exactly as `make release` embeds
// them in keyorix and keyorix-server (scripts/release/trust-keys.sh spec --release, pkg/trust
// ldflags), and builds a static binary (CGO_ENABLED=0): the offline machine needs no Go toolchain,
// module cache or checkout. A binary built from a checkout with uncommitted changes, or without
// version control information, refuses to sign.
//
//	keyorix-sign keys
//	keyorix-sign bundle  --key FILE --key-id ID --src DIR --checksums-sha256 HEX --version vX.Y.Z
//	                     [--min-upgrade-from vX.Y.Z] --out FILE
//	keyorix-sign license --key FILE --key-id ID --licensee NAME --not-after YYYY-MM-DD
//	                     [--plan P] [--features a,b] [--deployment-id ID] [--max-seats N] --out FILE
//	keyorix-sign probe   --purpose update|license --key FILE --key-id ID --out-dir DIR
//
// keys     prints the commit and every embedded key: purpose, key-id, validity end, fingerprint
//
//	(SHA-256 of the raw public key, as `keyorix trust keygen` prints it).
//
// bundle   signs the files of DIR as an update bundle. DIR must hold the release's checksums.txt;
//
//	its SHA-256 must equal --checksums-sha256 (the value recorded online after
//	scripts/release/verify-release.sh checked the cosign signature), and every other file
//	of DIR must be listed in it with the same SHA-256 (checksums.txt.sig/.pem may be
//	present unlisted). Listed files that are not in DIR are allowed and counted.
//
// license  issues a license token valid until the end of --not-after (UTC). The date must not be
//
//	after the signing key's validity end: every binary refuses the key, and so the
//	license, from the next day on.
//
// probe    writes the RC gate's ceremony probe for the key (scripts/release/readbackkeys probes):
//
//	DIR/<key-id>.bundle (one file, PROBE.txt, version v0.0.1) for an update key, or
//	DIR/<key-id>.token (licensee "TRUST PROBE, grants nothing", no features, valid until
//	the key's validity end) for a license key.
//
// Every signing command reads the private key from the --key file only (never from an argument
// or the environment; it never prints it) and refuses a key file that is a symbolic link, not a
// regular file, or open to group or others (mode & 077). Before signing it checks that the key-id
// is a line of the embedded list for that purpose, that the key's public half is that line's
// key, and that the line has a validity end that has not passed. After signing it verifies the
// output with the production verifier (pkg/bundleverify.Verify, pkg/licenseverify.Evaluate)
// under the registry the release binaries build from the same lines (pkg/trust.DefaultRegistry),
// and only then puts it at --out (never over an existing file). A bundle is written to a
// temporary file next to --out, read back and verified, then linked into place.
//
// Exit: 0 written | 1 refused or failed (reason on stderr) | 2 usage.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// updateSpec and licenseSpec are set by build.sh to the same text it passes to
// pkg/trust.updateKeysB64 / licenseKeysB64: "keyID=base64@YYYY-MM-DD,...". The tool reads key
// lines and validity ends from them; verification goes through pkg/trust.DefaultRegistry, and
// newAnchors refuses the two if they disagree.
var (
	updateSpec  string
	licenseSpec string
)

const (
	dateLayout = "2006-01-02"
	// maxKeyFileBytes bounds the key file read; a PKCS#8 Ed25519 PEM is about 120 bytes.
	maxKeyFileBytes = 16 << 10
	// maxChecksumsBytes bounds checksums.txt; a release lists a few dozen files.
	maxChecksumsBytes = 1 << 20
	checksumsName     = "checksums.txt"
	probeVersion      = "v0.0.1"
	probeLicensee     = "TRUST PROBE, grants nothing"
	keyCheckMessage   = "keyorix-sign: key check"
)

var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: keyorix-sign keys|bundle|license|probe [flags] (see docs/operations/trust-key-custody.md)")
		return 2
	}
	commit, buildErr := buildCommit()
	reg, regErr := trust.DefaultRegistry()
	var a *anchors
	if regErr == nil {
		a, regErr = newAnchors(updateSpec, licenseSpec, reg)
	}
	if regErr != nil {
		_, _ = fmt.Fprintln(stderr, "keyorix-sign: the embedded key lists are unusable:", regErr)
		return 1
	}
	e := &env{anchors: a, commit: commit, now: time.Now, log: stderr}
	if args[0] == "keys" {
		if buildErr != nil {
			_, _ = fmt.Fprintln(stderr, "keyorix-sign: warning:", buildErr)
		}
		e.printKeys(stdout)
		return 0
	}
	if buildErr != nil {
		_, _ = fmt.Fprintln(stderr, "keyorix-sign: refusing to sign:", buildErr)
		return 1
	}
	var err error
	switch args[0] {
	case "bundle":
		err = e.bundleCmd(args[1:])
	case "license":
		err = e.licenseCmd(args[1:])
	case "probe":
		err = e.probeCmd(args[1:])
	default:
		_, _ = fmt.Fprintf(stderr, "keyorix-sign: unknown command %q (want keys, bundle, license or probe)\n", args[0])
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		_, _ = fmt.Fprintln(stderr, "keyorix-sign:", err)
		return 2
	default:
		_, _ = fmt.Fprintln(stderr, "keyorix-sign: refused:", err)
		return 1
	}
}

// buildCommit returns the commit the binary was built from, or why its embedded key lists cannot
// be tied to one: no version control information, or a checkout with uncommitted changes (an
// edited or untracked deploy/trust file included).
func buildCommit() (string, error) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "", errors.New("no build information in this binary: build it with scripts/release/sign/build.sh")
	}
	var rev, modified string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return "", errors.New("built without version control information, so its key lists are not tied to a commit: build it with scripts/release/sign/build.sh from a git checkout")
	}
	if modified != "false" {
		return rev, fmt.Errorf("built from a checkout of %s with uncommitted changes, so its key lists may not be that commit's: build it from a clean checkout", rev)
	}
	return rev, nil
}

type env struct {
	anchors *anchors
	commit  string
	now     func() time.Time
	log     io.Writer
}

func (e *env) logf(format string, a ...any) {
	_, _ = fmt.Fprintf(e.log, "keyorix-sign: "+format+"\n", a...)
}

// --- embedded key lists ---

type listedKey struct {
	id  string
	pub ed25519.PublicKey
	// until is the last day (00:00 UTC) the key is trusted; zero when the line has no date.
	until time.Time
}

func (k listedKey) fingerprint() string {
	sum := sha256.Sum256(k.pub)
	return hex.EncodeToString(sum[:])
}

// expiresAt is the first instant every binary refuses the key (pkg/trust: 00:00 UTC the day after).
func (k listedKey) expiresAt() time.Time { return k.until.AddDate(0, 0, 1) }

type anchors struct {
	lists map[trust.Purpose][]listedKey
	// reg is the production verifier's registry, built by pkg/trust from the same lines.
	reg *trust.KeyRegistry
}

// newAnchors parses the two embedded lists and refuses them unless their key-ids per purpose are
// exactly reg's: the tool must judge keys by the lines the release binaries trust.
func newAnchors(update, license string, reg *trust.KeyRegistry) (*anchors, error) {
	a := &anchors{lists: map[trust.Purpose][]listedKey{}, reg: reg}
	for _, p := range []struct {
		purpose trust.Purpose
		spec    string
	}{{trust.PurposeUpdate, update}, {trust.PurposeLicense, license}} {
		keys, err := parseSpec(p.spec)
		if err != nil {
			return nil, fmt.Errorf("%s.pub: %w", p.purpose, err)
		}
		ids := make([]string, 0, len(keys))
		for _, k := range keys {
			ids = append(ids, k.id)
		}
		slices.Sort(ids)
		if got := reg.KeyIDs(p.purpose); !slices.Equal(ids, got) {
			return nil, fmt.Errorf("%s.pub: key-ids %v, but pkg/trust embeds %v: the binary was not built with build.sh", p.purpose, ids, got)
		}
		a.lists[p.purpose] = keys
	}
	return a, nil
}

// parseSpec reads "keyID=base64[@YYYY-MM-DD],..." (the text trust-keys.sh spec prints, already
// checked by it and by pkg/trust; this parse only extracts the fields).
func parseSpec(spec string) ([]listedKey, error) {
	var out []listedKey
	for part := range strings.SplitSeq(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, rest, ok := strings.Cut(part, "=")
		if !ok || id == "" {
			return nil, fmt.Errorf("malformed entry %q", part)
		}
		b64, date, dated := strings.Cut(rest, "@")
		pub, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key-id %q: not a base64 Ed25519 public key", id)
		}
		k := listedKey{id: id, pub: pub}
		if dated {
			if k.until, err = time.Parse(dateLayout, date); err != nil {
				return nil, fmt.Errorf("key-id %q: validity end %q is not YYYY-MM-DD", id, date)
			}
		}
		out = append(out, k)
	}
	return out, nil
}

func (e *env) printKeys(w io.Writer) {
	_, _ = fmt.Fprintf(w, "commit\t%s\n", e.commit)
	for _, p := range []trust.Purpose{trust.PurposeUpdate, trust.PurposeLicense} {
		if len(e.anchors.lists[p]) == 0 {
			_, _ = fmt.Fprintf(w, "%s\t(no key: deploy/trust/%s.pub was empty or missing at this commit)\n", p, p)
		}
		for _, k := range e.anchors.lists[p] {
			until := "no validity end"
			if !k.until.IsZero() {
				until = k.until.Format(dateLayout)
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p, k.id, until, k.fingerprint())
		}
	}
}

// checkKey refuses unless keyID is a line of the purpose's list whose key is priv's public half,
// with a validity end that has not passed at now; then it checks the same against the
// production registry with a signature made by priv.
func (e *env) checkKey(purpose trust.Purpose, keyID string, priv ed25519.PrivateKey) (listedKey, error) {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return listedKey{}, errors.New("the key file does not hold an Ed25519 private key")
	}
	other := trust.PurposeLicense
	if purpose == trust.PurposeLicense {
		other = trust.PurposeUpdate
	}
	list := e.anchors.lists[purpose]
	if len(list) == 0 {
		return listedKey{}, fmt.Errorf("this keyorix-sign (commit %s) embeds no %s key: deploy/trust/%s.pub was empty or missing at that commit; build it from the commit that holds the key line", e.commit, purpose, purpose)
	}
	i := slices.IndexFunc(list, func(k listedKey) bool { return k.id == keyID })
	if i < 0 {
		if slices.ContainsFunc(e.anchors.lists[other], func(k listedKey) bool { return k.id == keyID }) {
			return listedKey{}, fmt.Errorf("key-id %q is a %s key (deploy/trust/%s.pub), not a %s key", keyID, other, other, purpose)
		}
		return listedKey{}, fmt.Errorf("key-id %q is not a line of deploy/trust/%s.pub at commit %s (its key-ids: %s)", keyID, purpose, e.commit, strings.Join(e.ids(purpose), ", "))
	}
	line := list[i]
	if !bytes.Equal(line.pub, pub) {
		for _, p := range []trust.Purpose{purpose, other} {
			for _, k := range e.anchors.lists[p] {
				if bytes.Equal(k.pub, pub) {
					return listedKey{}, fmt.Errorf("the key file is the private half of key-id %q (%s), not of %q", k.id, p, keyID)
				}
			}
		}
		fp := listedKey{pub: pub}.fingerprint()
		return listedKey{}, fmt.Errorf("the key file's public half (fingerprint %s) is not the key of %q (fingerprint %s) nor of any other committed line: wrong key file, or the line in deploy/trust/%s.pub is not this key's", fp, keyID, line.fingerprint(), purpose)
	}
	if line.until.IsZero() {
		return listedKey{}, fmt.Errorf("the line for %q has no validity end (@YYYY-MM-DD): the release gate refuses it, so no release trusts this key", keyID)
	}
	if !e.now().UTC().Before(line.expiresAt()) {
		return listedKey{}, fmt.Errorf("key-id %q was trusted until the end of %s UTC: every binary refuses it now; sign with its successor", keyID, line.until.Format(dateLayout))
	}
	msg := []byte(keyCheckMessage)
	if err := e.anchors.reg.Verify(purpose, keyID, msg, ed25519.Sign(priv, msg)); err != nil {
		return listedKey{}, fmt.Errorf("pkg/trust refuses the key for %q: %w", keyID, err)
	}
	e.logf("key-id %s matches its line in deploy/trust/%s.pub (commit %s, fingerprint %s, trusted until the end of %s UTC)",
		keyID, purpose, e.commit, line.fingerprint(), line.until.Format(dateLayout))
	return line, nil
}

func (e *env) ids(p trust.Purpose) []string {
	var ids []string
	for _, k := range e.anchors.lists[p] {
		ids = append(ids, k.id)
	}
	return ids
}

// --- the key file ---

// readKeyFile reads an Ed25519 PKCS#8 PEM private key from path. It refuses a symbolic link, a
// non-regular file and a file open to group or others, and never puts the file's bytes into an
// error. The read buffer and the DER are cleared after parsing (best effort: the Go runtime may
// have copied them).
func readKeyFile(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: --key FILE is required (the private key is read only from a file)", errUsage)
	}
	li, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("key file %s is a symbolic link: point --key at the file itself", path)
	}
	f, err := os.Open(path) // #nosec G304 -- the custodian names the key file
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if !os.SameFile(li, fi) {
		return nil, fmt.Errorf("key file %s changed while it was opened", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("key file %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("key file %s is open to group or others (mode %04o): run chmod 600 %s, or decrypt it under umask 077", path, perm, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	defer clear(b)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if len(b) > maxKeyFileBytes {
		return nil, fmt.Errorf("key file %s is larger than %d bytes: not a key from `keyorix trust keygen`", path, maxKeyFileBytes)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("key file %s holds no PEM block (an age-encrypted copy must be decrypted onto the RAM disk first)", path)
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("key file %s holds a %q PEM block, want the \"PRIVATE KEY\" that `keyorix trust keygen` writes", path, block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("key file %s is not a PKCS#8 private key", path)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key file %s is not an Ed25519 key", path)
	}
	return priv, nil
}

// --- output ---

// publishVerified writes the output through write into a temporary file in out's directory, runs
// verify on that file, and only when it passes links it to out (refusing an existing out). The
// temporary file is removed on every path.
func publishVerified(out string, mode os.FileMode, write func(io.Writer) error, verify func(*os.File) error) error {
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s exists: choose a new --out, an existing file is never replaced", out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".unverified-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := write(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	r, err := os.Open(name) // #nosec G304 -- our own temporary file
	if err != nil {
		return err
	}
	verr := verify(r)
	_ = r.Close()
	if verr != nil {
		return fmt.Errorf("the output did not verify, nothing written: %w", verr)
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	if err := os.Link(name, out); err != nil {
		return fmt.Errorf("put the verified output at %s: %w", out, err)
	}
	return nil
}

// --- bundle ---

func (e *env) bundleCmd(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.SetOutput(e.log)
	keyPath := fs.String("key", "", "file holding the update private key (mode 600)")
	keyID := fs.String("key-id", "", "key-id of that key in deploy/trust/update.pub")
	src := fs.String("src", "", "directory with the release files and their checksums.txt")
	sumsSHA := fs.String("checksums-sha256", "", "SHA-256 of the verified release's checksums.txt, recorded online")
	version := fs.String("version", "", "bundle version, vX.Y.Z")
	minFrom := fs.String("min-upgrade-from", "", "oldest installed version that may import the bundle")
	out := fs.String("out", "", "bundle file to write; must not exist")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyID == "" || *src == "" || *sumsSHA == "" || *version == "" || *out == "" || fs.NArg() != 0 {
		return fmt.Errorf("%w: bundle needs --key, --key-id, --src, --checksums-sha256, --version and --out", errUsage)
	}
	return e.signBundle(*keyPath, *keyID, *src, *sumsSHA, *version, *minFrom, *out)
}

func (e *env) signBundle(keyPath, keyID, src, sumsSHA, version, minFrom, out string) error {
	if inside(out, src) {
		return fmt.Errorf("--out %s is inside --src %s: the next bundle would carry it", out, src)
	}
	priv, err := readKeyFile(keyPath)
	if err != nil {
		return err
	}
	defer clear(priv)
	if _, err := e.checkKey(trust.PurposeUpdate, keyID, priv); err != nil {
		return err
	}
	e.logf("hashing the files of %s ...", src)
	m, err := bundleverify.BuildManifest(src, version, keyID, minFrom, e.now())
	if err != nil {
		return err
	}
	absent, err := checkChecksums(src, m, sumsSHA)
	if err != nil {
		return err
	}
	e.logf("checksums.txt (sha256 %s) lists every file of %s with its hash; %d listed files are not in this bundle", strings.ToLower(sumsSHA), src, absent)
	return e.writeBundle(m, src, priv, out)
}

func (e *env) writeBundle(m *bundleverify.Manifest, src string, priv ed25519.PrivateKey, out string) error {
	sig, err := bundleverify.Sign(m, priv)
	if err != nil {
		return err
	}
	e.logf("writing and verifying %s (%d files) ...", out, len(m.Components))
	err = publishVerified(out, 0o644,
		func(w io.Writer) error {
			bw := bufio.NewWriter(w)
			if err := bundleverify.WriteBundle(bw, src, m, sig); err != nil {
				return err
			}
			return bw.Flush()
		},
		func(r *os.File) error {
			got, err := bundleverify.Verify(bufio.NewReader(r), e.anchors.reg)
			if err != nil {
				return err
			}
			want, _ := m.MarshalCanonical()
			have, _ := got.MarshalCanonical()
			if !bytes.Equal(want, have) {
				return errors.New("the verified manifest is not the one signed")
			}
			return nil
		})
	if err != nil {
		return err
	}
	e.logf("wrote %s: version %s, key-id %s, %d files, verified with pkg/bundleverify", out, m.Version, m.KeyID, len(m.Components))
	return nil
}

var checksumLine = regexp.MustCompile(`^([0-9a-f]{64}) [ *]([^/\\]+)$`)

// checksumsUnlisted are the files a release directory may hold that checksums.txt cannot list.
var checksumsUnlisted = map[string]bool{checksumsName: true, checksumsName + ".sig": true, checksumsName + ".pem": true}

// checkChecksums refuses unless src/checksums.txt has SHA-256 wantSHA and lists every component of
// m (other than checksumsUnlisted) with the SHA-256 the manifest pins. It compares against the
// manifest, the hashes that get signed, not a second read of the files. It returns how many listed
// names are not components.
func checkChecksums(src string, m *bundleverify.Manifest, wantSHA string) (int, error) {
	wantSHA = strings.ToLower(strings.TrimSpace(wantSHA))
	if len(wantSHA) != 64 || strings.Trim(wantSHA, "0123456789abcdef") != "" {
		return 0, fmt.Errorf("%w: --checksums-sha256 must be 64 hex digits", errUsage)
	}
	pins := map[string]string{}
	for _, c := range m.Components {
		pins[c.Path] = c.SHA256
	}
	got, ok := pins[checksumsName]
	if !ok {
		return 0, fmt.Errorf("%s has no %s: copy the release's %s next to the files", src, checksumsName, checksumsName)
	}
	if got != wantSHA {
		return 0, fmt.Errorf("%s in %s has sha256 %s, not the %s recorded from the verified release: it was changed or is another release's", checksumsName, src, got, wantSHA)
	}
	p := filepath.Join(src, checksumsName)
	b, err := os.ReadFile(p) // #nosec G304 -- inside the custodian's --src
	if err != nil {
		return 0, err
	}
	if len(b) > maxChecksumsBytes {
		return 0, fmt.Errorf("%s is larger than %d bytes", p, maxChecksumsBytes)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != wantSHA {
		return 0, fmt.Errorf("%s changed while the bundle was assembled", p)
	}
	listed := map[string]string{}
	for n, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		mm := checksumLine.FindStringSubmatch(line)
		if mm == nil || mm[2] == "." || mm[2] == ".." {
			return 0, fmt.Errorf("%s line %d is not \"<sha256>  <file name>\"", p, n+1)
		}
		if _, dup := listed[mm[2]]; dup {
			return 0, fmt.Errorf("%s line %d lists %s a second time", p, n+1, mm[2])
		}
		listed[mm[2]] = mm[1]
	}
	for path, sum := range pins {
		if checksumsUnlisted[path] {
			continue
		}
		want, ok := listed[path]
		if !ok {
			return 0, fmt.Errorf("%s is in %s but not listed in %s: only files of the verified release may go into a bundle", path, src, checksumsName)
		}
		if want != sum {
			return 0, fmt.Errorf("%s has sha256 %s, but %s lists %s: the file is not the released one", path, sum, checksumsName, want)
		}
	}
	absent := 0
	for name := range listed {
		if _, ok := pins[name]; !ok {
			absent++
		}
	}
	return absent, nil
}

// inside reports whether path is dir or below it (lexically, after making both absolute).
func inside(path, dir string) bool {
	ap, err1 := filepath.Abs(path)
	ad, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(ad, ap)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// --- license ---

func (e *env) licenseCmd(args []string) error {
	fs := flag.NewFlagSet("license", flag.ContinueOnError)
	fs.SetOutput(e.log)
	keyPath := fs.String("key", "", "file holding the license private key (mode 600)")
	keyID := fs.String("key-id", "", "key-id of that key in deploy/trust/license.pub")
	licensee := fs.String("licensee", "", "licensee name")
	plan := fs.String("plan", "", "plan name")
	features := fs.String("features", "", "comma-separated feature keys")
	deployment := fs.String("deployment-id", "", "bind the license to one deployment id (required with --features)")
	seats := fs.Int("max-seats", 0, "seat limit (0: none)")
	notAfter := fs.String("not-after", "", "last valid day, YYYY-MM-DD (UTC); not after the key's validity end")
	out := fs.String("out", "", "token file to write; must not exist")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyID == "" || *licensee == "" || *notAfter == "" || *out == "" || fs.NArg() != 0 {
		return fmt.Errorf("%w: license needs --key, --key-id, --licensee, --not-after and --out", errUsage)
	}
	day, err := time.Parse(dateLayout, *notAfter)
	if err != nil {
		return fmt.Errorf("%w: --not-after %q is not YYYY-MM-DD", errUsage, *notAfter)
	}
	if *seats < 0 {
		return fmt.Errorf("%w: --max-seats must not be negative", errUsage)
	}
	lic := licenseverify.License{
		Licensee:     strings.TrimSpace(*licensee),
		Plan:         strings.TrimSpace(*plan),
		DeploymentID: strings.TrimSpace(*deployment),
		MaxSeats:     *seats,
		KeyID:        *keyID,
		NotAfter:     endOfDay(day),
	}
	for f := range strings.SplitSeq(*features, ",") {
		if f = strings.TrimSpace(f); f != "" {
			lic.Features = append(lic.Features, f)
		}
	}
	return e.signLicense(*keyPath, lic, *out)
}

// endOfDay is the last second of day (UTC), the license's not_after for a --not-after date.
func endOfDay(day time.Time) time.Time {
	return day.UTC().AddDate(0, 0, 1).Add(-time.Second)
}

func (e *env) signLicense(keyPath string, lic licenseverify.License, out string) error {
	// A license that grants features works on every install that trusts the key unless it names
	// a deployment; refused before the key is read (the rule of LICENSE-CLOCK-1's issuing policy).
	if len(lic.Features) > 0 && strings.TrimSpace(lic.DeploymentID) == "" {
		return fmt.Errorf("a license that grants features must be bound to a deployment: set --deployment-id")
	}
	priv, err := readKeyFile(keyPath)
	if err != nil {
		return err
	}
	defer clear(priv)
	line, err := e.checkKey(trust.PurposeLicense, lic.KeyID, priv)
	if err != nil {
		return err
	}
	now := e.now().UTC().Truncate(time.Second)
	if !lic.NotAfter.After(now) {
		return fmt.Errorf("not_after %s is not in the future", lic.NotAfter.Format(time.RFC3339))
	}
	if lic.NotAfter.After(line.expiresAt()) {
		return fmt.Errorf("not_after %s is after the end of %s, the validity end of key-id %q: every binary refuses the key, and so this license, from the next day; choose an earlier date or sign with a key that lasts longer",
			lic.NotAfter.Format(dateLayout), line.until.Format(dateLayout), lic.KeyID)
	}
	lic.IssuedAt = now
	tok, err := licenseverify.Issue(lic, priv)
	if err != nil {
		return err
	}
	err = publishVerified(out, 0o600,
		func(w io.Writer) error { _, err := io.WriteString(w, tok+"\n"); return err },
		func(r *os.File) error { return e.verifyToken(r, lic) })
	if err != nil {
		return err
	}
	e.logf("wrote %s: licensee %q, features %v, not_after %s, key-id %s, verified with pkg/licenseverify",
		out, lic.Licensee, lic.Features, lic.NotAfter.Format(time.RFC3339), lic.KeyID)
	return nil
}

// verifyToken evaluates the written token as a server would (no grace) and refuses unless it is
// in force and carries exactly lic's terms.
func (e *env) verifyToken(r io.Reader, lic licenseverify.License) error {
	b, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return err
	}
	st := licenseverify.Evaluate(string(b), e.anchors.reg, lic.DeploymentID, e.now(), 0)
	if !st.Grants() {
		return fmt.Errorf("pkg/licenseverify evaluates it as %s: %s", st.State, st.Reason)
	}
	if st.Licensee != lic.Licensee || st.Plan != lic.Plan || !st.NotAfter.Equal(lic.NotAfter) ||
		st.DeploymentID != lic.DeploymentID || st.MaxSeats != lic.MaxSeats || !slices.Equal(st.Features, lic.Features) {
		return errors.New("pkg/licenseverify reads other terms than the ones signed")
	}
	return nil
}

// --- probes ---

func (e *env) probeCmd(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(e.log)
	purpose := fs.String("purpose", "", "update or license")
	keyPath := fs.String("key", "", "file holding the private key (mode 600)")
	keyID := fs.String("key-id", "", "key-id of that key in deploy/trust")
	outDir := fs.String("out-dir", "", "existing directory for <key-id>.bundle / <key-id>.token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyID == "" || *outDir == "" || fs.NArg() != 0 {
		return fmt.Errorf("%w: probe needs --purpose, --key, --key-id and --out-dir", errUsage)
	}
	if fi, err := os.Stat(*outDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("%w: --out-dir %s is not an existing directory", errUsage, *outDir)
	}
	switch trust.Purpose(*purpose) {
	case trust.PurposeUpdate:
		return e.probeBundle(*keyPath, *keyID, *outDir)
	case trust.PurposeLicense:
		return e.probeLicense(*keyPath, *keyID, *outDir)
	}
	return fmt.Errorf("%w: --purpose must be update or license", errUsage)
}

// probeBundle writes outDir/<keyID>.bundle: one file, PROBE.txt, signed with the update key. The
// RC gate verifies it with `keyorix bundle verify --force`; it carries nothing to install.
func (e *env) probeBundle(keyPath, keyID, outDir string) error {
	priv, err := readKeyFile(keyPath)
	if err != nil {
		return err
	}
	defer clear(priv)
	if _, err := e.checkKey(trust.PurposeUpdate, keyID, priv); err != nil {
		return err
	}
	src, err := os.MkdirTemp(outDir, ".probe-src-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(src) }()
	text := "keyorix trust probe for update key-id " + keyID + " (commit " + e.commit + "); it installs nothing\n"
	if err := os.WriteFile(filepath.Join(src, "PROBE.txt"), []byte(text), 0o600); err != nil {
		return err
	}
	m, err := bundleverify.BuildManifest(src, probeVersion, keyID, "", e.now())
	if err != nil {
		return err
	}
	return e.writeBundle(m, src, priv, filepath.Join(outDir, keyID+".bundle"))
}

// probeLicense writes outDir/<keyID>.token: a license that grants nothing, bound to no
// deployment, valid until the key's validity end. The RC gate requires state active or
// expiring_soon and key_id equal to the file name.
func (e *env) probeLicense(keyPath, keyID, outDir string) error {
	k, ok := e.listed(trust.PurposeLicense, keyID)
	if !ok || k.until.IsZero() {
		// checkKey names the reason; it runs inside signLicense after the key file is read.
		k.until = e.now().UTC()
	}
	lic := licenseverify.License{Licensee: probeLicensee, KeyID: keyID, NotAfter: endOfDay(k.until)}
	return e.signLicense(keyPath, lic, filepath.Join(outDir, keyID+".token"))
}

func (e *env) listed(p trust.Purpose, id string) (listedKey, bool) {
	for _, k := range e.anchors.lists[p] {
		if k.id == id {
			return k, true
		}
	}
	return listedKey{}, false
}
