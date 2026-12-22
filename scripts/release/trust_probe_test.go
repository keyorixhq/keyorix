package release_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// TRUST-PROBE-1 (T-01, T-17): the release must prove that the committed public keys are the halves
// of the private keys and that each is embedded for its own purpose. Every key here is generated in
// memory for the test; the probes are signed with those keys the way the key ceremony signs the
// real ones (airgapkit bundle-build / license-issue), and the CLI is built from the repository with
// the lists set by -X, stripped like a release binary.

type probeKey struct {
	id   string
	pub  string
	priv ed25519.PrivateKey
}

func newProbeKey(t *testing.T, id string) probeKey {
	t.Helper()
	pub, priv, err := trust.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return probeKey{id: id, pub: trust.EncodePublicKeyBase64(pub), priv: priv}
}

func (k probeKey) line() string { return k.id + "=" + k.pub }

// typo returns the key line with one character of the public key changed, still a valid Ed25519
// point (a typo the parser cannot see).
func typo(t *testing.T, k probeKey) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for pos := 5; pos < 40; pos++ {
		for _, c := range alphabet {
			if byte(c) == k.pub[pos] {
				continue
			}
			cand := k.pub[:pos] + string(c) + k.pub[pos+1:]
			raw, err := decodeStd(cand)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				continue
			}
			if trust.NewRegistry().Add(trust.PurposeUpdate, k.id, ed25519.PublicKey(raw)) == nil {
				return k.id + "=" + cand
			}
		}
	}
	t.Fatal("no one-character typo of the key is a valid point")
	return ""
}

func decodeStd(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// buildProbeCLI builds the keyorix CLI with the given embedded lists, stripped like a release.
func buildProbeCLI(t *testing.T, name string, update, license []string) string {
	t.Helper()
	return buildProbeCLIFor(t, name, runtime.GOOS, runtime.GOARCH, update, license)
}

// buildProbeCLIFor builds the CLI for goos/goarch, as the release cross-compiles it.
func buildProbeCLIFor(t *testing.T, name, goos, goarch string, update, license []string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "keyorix-"+name)
	ldflags := "-s -w -X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=" + strings.Join(update, ",") +
		" -X github.com/keyorixhq/keyorix/pkg/trust.licenseKeysB64=" + strings.Join(license, ",")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", out, ".")
	cmd.Dir = filepath.Join(repoRoot(t), "cli")
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build CLI %s: %v\n%s", name, err, b)
	}
	return out
}

// signBundleProbe writes <dir>/<file> as a bundle naming id, signed with priv.
func signBundleProbe(t *testing.T, dir, file, id string, priv ed25519.PrivateKey) {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "PROBE"), []byte("trust probe; grants nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := bundleverify.BuildManifest(src, "v0.0.1", id, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundleverify.Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := bundleverify.WriteBundle(&buf, src, m, sig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// signTokenProbe writes <dir>/<file> as a license token naming id, signed with priv, valid days.
func signTokenProbe(t *testing.T, dir, file, id string, priv ed25519.PrivateKey, days int) {
	t.Helper()
	now := time.Now().UTC()
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "TRUST PROBE, grants nothing", IssuedAt: now.Add(-48 * time.Hour),
		NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), KeyID: id,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runReadback(t *testing.T, args ...string) (string, int) {
	t.Helper()
	out, err := exec.Command("bash", append([]string{"./binary-readback.sh"}, args...)...).CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run: %v", err)
	}
	return string(out), ee.ExitCode()
}

func TestTrustProbeKeysAndProbes(t *testing.T) {
	requireReadbackTools(t)
	if testing.Short() {
		t.Skip("builds the CLI eight times")
	}
	if runtime.GOOS == "windows" {
		t.Skip("release tooling is bash")
	}
	upd, updStandby := newProbeKey(t, "update-2026"), newProbeKey(t, "update-2027")
	lic, licStandby := newProbeKey(t, "license-2026"), newProbeKey(t, "license-2027")
	stranger := newProbeKey(t, "update-2026") // same id, another private key

	goodU := []string{upd.line(), updStandby.line()}
	goodL := []string{lic.line(), licStandby.line()}
	typoU := []string{typo(t, upd), updStandby.line()}
	expiredU := []string{upd.line() + "@2020-01-01", updStandby.line()}

	files := writeKeyFiles(t, goodU, goodL)
	typoFiles := writeKeyFiles(t, typoU, goodL)
	expiredFiles := writeKeyFiles(t, expiredU, goodL)

	good := buildProbeCLI(t, "good", goodU, goodL)
	swapped := buildProbeCLI(t, "swapped", goodL, goodU)
	oneSided := buildProbeCLI(t, "one-sided", append(append([]string{}, goodU...), goodL...), nil)
	typoBin := buildProbeCLI(t, "typo", typoU, goodL)
	expired := buildProbeCLI(t, "expired", expiredU, goodL)
	standbyOnly := buildProbeCLI(t, "standby-only", []string{updStandby.line()}, []string{licStandby.line()})
	// release.yml reads back all four cross-compiled CLIs on one linux/amd64 runner
	foreignOS := "linux"
	if runtime.GOOS == "linux" {
		foreignOS = "darwin"
	}
	foreign := buildProbeCLIFor(t, "foreign", foreignOS, runtime.GOARCH, goodU, goodL)
	foreignOdd := buildProbeCLIFor(t, "foreign-standby-only", foreignOS, runtime.GOARCH, []string{updStandby.line()}, []string{licStandby.line()})

	// probe directories: the full ceremony set, then variants of it
	probeSet := func(skip ...string) string {
		dir := t.TempDir()
		skipped := map[string]bool{}
		for _, s := range skip {
			skipped[s] = true
		}
		for _, k := range []probeKey{upd, updStandby} {
			if !skipped[k.id+".bundle"] {
				signBundleProbe(t, dir, k.id+".bundle", k.id, k.priv)
			}
		}
		for _, k := range []probeKey{lic, licStandby} {
			if !skipped[k.id+".token"] {
				signTokenProbe(t, dir, k.id+".token", k.id, k.priv, 3650)
			}
		}
		return dir
	}
	full := probeSet()
	standbyProbesOnly := probeSet(upd.id+".bundle", lic.id+".token")
	noStandby := probeSet(updStandby.id + ".bundle")
	wrongPurpose := probeSet(lic.id + ".token")
	signBundleProbe(t, wrongPurpose, lic.id+".bundle", lic.id, lic.priv)
	strangerSigned := probeSet(upd.id + ".bundle")
	signBundleProbe(t, strangerSigned, upd.id+".bundle", upd.id, stranger.priv)
	misnamed := probeSet(updStandby.id + ".bundle")
	signBundleProbe(t, misnamed, updStandby.id+".bundle", upd.id, upd.priv) // filed as standby, names the active id
	stray := probeSet()
	if err := os.WriteFile(filepath.Join(stray, "notes.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := probeSet(lic.id + ".token")
	if err := os.Symlink(filepath.Join(full, lic.id+".token"), filepath.Join(linked, lic.id+".token")); err != nil {
		t.Fatal(err)
	}
	expiredProbe := probeSet(lic.id + ".token")
	signTokenProbe(t, expiredProbe, lic.id+".token", lic.id, lic.priv, -30)

	cases := []struct {
		name string
		args []string
		want int
		msg  string // required in the output
	}{
		// item 2: per-purpose readback of the CLI
		{"keys: good keys, each for its purpose", []string{"keys", good, files}, 0, "purpose OK"},
		{"keys: update.pub and license.pub swapped in the binary fail", []string{"keys", swapped, files}, 1, "is not trusted under update"},
		{"keys: every key embedded as update, none as license (one-sided) fails", []string{"keys", oneSided, files}, 1, "DIFFER"},
		{"keys: an expired key fails", []string{"keys", expired, expiredFiles}, 1, "is expired under update"},
		{"keys: a binary with only the standby keys fails", []string{"keys", standbyOnly, files}, 1, "DIFFER"},
		{"keys: a typo in a committed key passes the readback (the binary matches the files)", []string{"keys", typoBin, typoFiles}, 0, "purpose OK"},
		{"keys: a CLI built for another platform: lists compared, purpose not read (the rc gate refuses that)", []string{"keys", foreign, files}, 0, "purpose not read"},
		{"keys: a CLI built for another platform with other keys fails", []string{"keys", foreignOdd, files}, 1, "DIFFER"},

		// item 1: probes signed with the private keys
		{"probes: good keys, active and standby probes", []string{"probes", good, full, files}, 0, "probe\tupdate\tupdate-2027\t"},
		{"probes: swapped files fail", []string{"probes", swapped, full, writeKeyFiles(t, goodL, goodU)}, 1, "is a license key; its probe must be <id>.token"},
		{"probes: swapped binary fails", []string{"probes", swapped, full, files}, 1, "not trusted for this purpose"},
		{"probes: a typo key fails (bad signature)", []string{"probes", typoBin, full, typoFiles}, 1, "bad signature"},
		{"probes: a probe signed by another private key under the same id fails", []string{"probes", good, strangerSigned, files}, 1, "bad signature"},
		{"probes: standby probes only fail (active probes missing)", []string{"probes", good, standbyProbesOnly, files}, 1, "update-2026.bundle missing"},
		{"probes: a missing standby probe fails", []string{"probes", good, noStandby, files}, 1, "update-2027.bundle missing"},
		{"probes: an expired key fails", []string{"probes", expired, full, expiredFiles}, 1, "past its validity end"},
		{"probes: an expired probe license fails", []string{"probes", good, expiredProbe, files}, 1, "issue a new probe"},
		{"probes: a license key's probe filed as a bundle fails (wrong purpose)", []string{"probes", good, wrongPurpose, files}, 1, "its probe must be <id>.token"},
		{"probes: a probe naming another key id fails", []string{"probes", good, misnamed, files}, 1, "not as signed by key-id update-2027"},
		{"probes: a stray file in the probe directory fails", []string{"probes", good, stray, files}, 1, "notes.txt: no committed key"},
		{"probes: a symlinked probe fails", []string{"probes", good, linked, files}, 1, "not a regular file"},
		{"probes: an empty probe directory fails", []string{"probes", good, t.TempDir(), files}, 1, "missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, got := runReadback(t, tc.args...)
			if got != tc.want {
				t.Fatalf("exit %d, want %d\n%s", got, tc.want, out)
			}
			if !strings.Contains(out, tc.msg) {
				t.Fatalf("output lacks %q:\n%s", tc.msg, out)
			}
		})
	}
}
