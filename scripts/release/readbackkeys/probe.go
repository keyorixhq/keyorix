package main

// The two subcommands below ask a built keyorix CLI, not the key files, which key-id it trusts for
// which purpose (TRUST-PROBE-1, findings T-01 and T-17):
//
//	readbackkeys purpose CLI UPDATE_SPEC LICENSE_SPEC
//	readbackkeys probes  CLI PROBE_DIR UPDATE_SPEC LICENSE_SPEC
//
// UPDATE_SPEC and LICENSE_SPEC are the committed lists as trust-keys.sh spec prints them
// ("id=base64[@YYYY-MM-DD],..."; empty for none). Only the key ids are used.
//
// purpose  For every committed key id, a decoy bundle and a decoy license token (format 1) whose
//          signature set (pkg/trust) names that id with a random 64-byte Ed25519 signature are
//          verified with the CLI (`bundle verify --force`, `license status --license`).
//          pkg/trust's KeyRegistry.VerifySet looks the id up under the
//          purpose before it checks the signature, so the CLI's answer classifies the id: "signature
//          verification failed" = trusted for that purpose, "no trusted key(s)" = not trusted for it,
//          "past its validity end" = trusted but expired. An update id must be trusted for update
//          and not for license, and the other way round; an expired key, an unrecognised answer or a
//          CLI that cannot load its keys fails. No key is generated or read: a random signature
//          verifies under no key. This proves the purpose mapping of the CLI binary only; a server
//          binary has no offline verify command and is not covered.
//
// probes   PROBE_DIR holds one artefact per committed key id, signed at the key ceremony with that
//          key's private half: "<id>.bundle" for an update key, "<id>.token" for a license key,
//          regular files only. Each is verified with the CLI and must pass, naming its own id: a
//          bundle must be "Bundle verified ... signed by:  key-id <id>", a token must be state
//          active or expiring_soon whose signature set names exactly the key-id <id>. A missing probe, a probe for an id that is not
//          committed, a probe filed under the other purpose, a stray entry, a bad signature (the
//          committed public key is not the half of the key that signed) and an expired key or probe
//          all fail. A line "probe<TAB>purpose<TAB>id<TAB>sha256<TAB>file" is printed per verified
//          probe, for the rc-gate result.
//
// Exit for both: 0 every check passed | 1 a check failed (named on stderr) | 2 usage or an unreadable
// input.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

const cliTimeout = 60 * time.Second

const (
	purposeUpdate  = "update"
	purposeLicense = "license"
)

// The CLI's answers, from pkg/trust's error texts and cli/cmd's output.
var (
	reBadSig  = regexp.MustCompile(`trust: signature verification failed`)
	reUnknown = regexp.MustCompile(`trust: no trusted key for key-id|trust: no trusted keys configured for purpose`)
	reExpired = regexp.MustCompile(`trust: trusted key is past its validity end`)
	reState   = regexp.MustCompile(`(?m)^  state: +(\S+)$`)
	idShape   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// verdict is what the CLI said about a key id under one purpose.
type verdict string

const (
	vTrusted  verdict = "trusted"
	vAbsent   verdict = "not trusted"
	vExpired  verdict = "expired"
	vUnclear  verdict = "unrecognised answer"
	vVerified verdict = "verified" // only a real signature gets here
)

// specIDs returns the key ids of a "id=base64[@date],..." list.
func specIDs(spec string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var ids []string
	for entry := range strings.SplitSeq(spec, ",") {
		id, _, ok := strings.Cut(entry, "=")
		if !ok || id == "" || !idShape.MatchString(id) {
			return nil, fmt.Errorf("key list entry %q is not id=base64", entry)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// runCLI runs the CLI with an empty HOME and no inherited environment besides PATH, so no user
// config takes part, and returns its combined output and exit status.
func runCLI(cli, home string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...) // #nosec G204 G702 -- the CLI under test is the tool's input // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- cli is the release CLI binary the operator passes on this gate tool's own command line, args are fixed by this tool; no remote input reaches it
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
	cmd.Dir = home
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.String(), -1, fmt.Errorf("%s %s: timed out after %s", cli, strings.Join(args, " "), cliTimeout)
	}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return out.String(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.String(), -1, fmt.Errorf("run %s: %w", cli, err)
	}
	return out.String(), 0, nil
}

func classify(out string) verdict {
	switch {
	case reExpired.MatchString(out):
		return vExpired
	case reBadSig.MatchString(out):
		return vTrusted
	case reUnknown.MatchString(out):
		return vAbsent
	}
	return vUnclear
}

func randomSig() ([]byte, error) {
	sig := make([]byte, 64)
	_, err := rand.Read(sig)
	return sig, err
}

// decoySignatureSet returns a format-1 signature set with one Ed25519 entry that names id and
// carries a random signature.
func decoySignatureSet(id string) ([]byte, error) {
	sig, err := randomSig()
	if err != nil {
		return nil, err
	}
	return trust.MarshalSignatureSet(trust.NewEd25519Signature(id, sig))
}

// decoyBundle writes a bundle that names id and carries a random signature.
func decoyBundle(work, id string) (string, error) {
	src := filepath.Join(work, "decoy-src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(src, "DECOY"), []byte("readbackkeys purpose decoy; grants nothing\n"), 0o600); err != nil {
		return "", err
	}
	m, err := bundleverify.BuildManifest(src, "v0.0.1", id, "", time.Now())
	if err != nil {
		return "", err
	}
	set, err := decoySignatureSet(id)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := bundleverify.WriteBundle(&buf, src, m, set); err != nil {
		return "", err
	}
	p := filepath.Join(work, "decoy.bundle")
	return p, os.WriteFile(p, buf.Bytes(), 0o600)
}

// decoyToken writes a license token that names id and carries a random signature.
func decoyToken(work, id string) (string, error) {
	now := time.Now().UTC()
	payload, err := json.Marshal(&licenseverify.License{Format: licenseverify.LicenseFormat, Licensee: "readbackkeys purpose decoy", IssuedAt: now, NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		return "", err
	}
	set, err := decoySignatureSet(id)
	if err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(set)
	p := filepath.Join(work, "decoy.token")
	return p, os.WriteFile(p, []byte(tok+"\n"), 0o600)
}

// askPurpose returns what the CLI says about id under purpose, for a decoy that cannot verify.
func askPurpose(cli, work, purpose, id string) (verdict, string, error) {
	var (
		path string
		err  error
		args []string
	)
	if purpose == purposeUpdate {
		path, err = decoyBundle(work, id)
		args = []string{"bundle", "verify", "--force", path}
	} else {
		path, err = decoyToken(work, id)
		args = []string{"license", "status", "--license", path}
	}
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.Remove(path) }()
	out, code, err := runCLI(cli, work, args...)
	if err != nil {
		return "", "", err
	}
	if purpose == purposeUpdate && code == 0 {
		return vUnclear, out, nil // a random signature verified: never acceptable
	}
	if purpose == purposeLicense {
		if m := reState.FindStringSubmatch(out); m == nil || m[1] != "invalid" {
			return vUnclear, out, nil
		}
	}
	return classify(out), out, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:] // cobra and license status put the reason last
	}
	return strings.TrimSpace(s)
}

func runPurpose(args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		_, _ = fmt.Fprintln(stderr, "usage: readbackkeys purpose CLI UPDATE_SPEC LICENSE_SPEC")
		return 2
	}
	cli := args[0]
	ids := map[string][]string{}
	for i, p := range []string{purposeUpdate, purposeLicense} {
		got, err := specIDs(args[1+i])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "readbackkeys: %s spec: %v\n", p, err)
			return 2
		}
		ids[p] = got
	}
	if len(ids[purposeUpdate])+len(ids[purposeLicense]) == 0 {
		_, _ = fmt.Fprintln(stderr, "readbackkeys: purpose: no committed keys: nothing to prove")
		return 1
	}
	work, err := os.MkdirTemp("", "readbackkeys-purpose-")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
		return 2
	}
	defer func() { _ = os.RemoveAll(work) }()
	fails := 0
	for _, own := range []string{purposeUpdate, purposeLicense} {
		other := purposeLicense
		if own == purposeLicense {
			other = purposeUpdate
		}
		for _, id := range ids[own] {
			for _, ask := range []string{own, other} {
				want := vTrusted
				if ask == other {
					want = vAbsent
				}
				got, out, err := askPurpose(cli, work, ask, id)
				if err != nil {
					_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
					return 2
				}
				if got == want {
					_, _ = fmt.Fprintf(stdout, "purpose\t%s-key %s\t%s under %s: OK\n", own, id, want, ask)
					continue
				}
				fails++
				_, _ = fmt.Fprintf(stderr, "FAIL purpose: %s key %q is %s under %s in %s, want %s (CLI said: %s)\n",
					own, id, got, ask, filepath.Base(cli), want, lastLine(out))
			}
		}
	}
	if fails > 0 {
		return 1
	}
	return 0
}

func sha256File(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- a probe file the caller named
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// tokenKeyID returns the key-id a license token's signature set names (unverified; the CLI
// verifies it). It returns "" unless the set parses and names exactly one key-id.
func tokenKeyID(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- a probe file the caller named
	if err != nil {
		return ""
	}
	_, sigPart, ok := strings.Cut(strings.TrimSpace(string(b)), ".")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil {
		return ""
	}
	set, err := trust.ParseSignatureSet(raw)
	if err != nil || len(set.Signatures) != 1 {
		return ""
	}
	return set.Signatures[0].KeyID
}

// verifyProbe returns "" when the CLI verifies the probe at path as signed by id, else the reason.
func verifyProbe(cli, work, purpose, id, path string) (string, error) {
	if purpose == purposeUpdate {
		out, code, err := runCLI(cli, work, "bundle", "verify", "--force", path)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return describe(out), nil
		}
		if !strings.Contains(out, "\n  signed by:  key-id "+id+" (trusted, embedded)\n") {
			return "verified, but not as signed by key-id " + id + " (" + lastLine(out) + ")", nil
		}
		return "", nil
	}
	if named := tokenKeyID(path); named != id {
		return fmt.Sprintf("the token names key_id %q, not %q", named, id), nil
	}
	out, _, err := runCLI(cli, work, "license", "status", "--license", path)
	if err != nil {
		return "", err
	}
	m := reState.FindStringSubmatch(out)
	switch {
	case m == nil:
		return "no license state in the CLI's answer (" + lastLine(out) + ")", nil
	case m[1] == "active" || m[1] == "expiring_soon":
		return "", nil
	case m[1] == "expired":
		return "the probe license itself has expired: issue a new probe (" + lastLine(out) + ")", nil
	}
	return describe(out), nil
}

func describe(out string) string {
	switch classify(out) {
	case vExpired:
		return "the key is past its validity end in this binary"
	case vTrusted:
		return "bad signature: the committed public key is not the key that signed the probe (" + lastLine(out) + ")"
	case vAbsent:
		return "the key id is not trusted for this purpose in this binary (" + lastLine(out) + ")"
	}
	return "not verified: " + lastLine(out)
}

func runProbes(args []string, stdout, stderr io.Writer) int {
	if len(args) != 4 {
		_, _ = fmt.Fprintln(stderr, "usage: readbackkeys probes CLI PROBE_DIR UPDATE_SPEC LICENSE_SPEC")
		return 2
	}
	cli, dir := args[0], args[1]
	want := map[string]string{} // file name -> purpose
	idOf := map[string]string{}
	other := map[string]string{} // the name the same id would have under the other purpose
	for i, p := range []string{purposeUpdate, purposeLicense} {
		ids, err := specIDs(args[2+i])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "readbackkeys: %s spec: %v\n", p, err)
			return 2
		}
		ext, oext := ".bundle", ".token"
		if p == purposeLicense {
			ext, oext = ".token", ".bundle"
		}
		for _, id := range ids {
			want[id+ext] = p
			idOf[id+ext] = id
			other[id+oext] = p
		}
	}
	if len(want) == 0 {
		_, _ = fmt.Fprintln(stderr, "readbackkeys: probes: no committed keys: nothing to prove")
		return 1
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "readbackkeys: probe directory: %v\n", err)
		return 2
	}
	work, err := os.MkdirTemp("", "readbackkeys-probes-")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
		return 2
	}
	defer func() { _ = os.RemoveAll(work) }()

	fails := 0
	fail := func(format string, a ...any) {
		fails++
		_, _ = fmt.Fprintf(stderr, "FAIL probe: "+format+"\n", a...)
	}
	seen := map[string]bool{}
	var lines []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() {
			fail("%s: not a regular file (a probe is a plain file; symlinks and directories are refused)", name)
			continue
		}
		purpose, ok := want[name]
		if !ok {
			if p, wrong := other[name]; wrong {
				fail("%s: %s is a %s key; its probe must be %s", name, strings.TrimSuffix(strings.TrimSuffix(name, ".bundle"), ".token"), p,
					map[string]string{purposeUpdate: "<id>.bundle", purposeLicense: "<id>.token"}[p])
			} else {
				fail("%s: no committed key has this name (want <update-id>.bundle or <license-id>.token)", name)
			}
			continue
		}
		seen[name] = true
		path := filepath.Join(dir, name)
		reason, err := verifyProbe(cli, work, purpose, idOf[name], path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
			return 2
		}
		if reason != "" {
			fail("%s (%s key %s): %s", name, purpose, idOf[name], reason)
			continue
		}
		sum, err := sha256File(path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "readbackkeys: %v\n", err)
			return 2
		}
		lines = append(lines, fmt.Sprintf("probe\t%s\t%s\t%s\t%s", purpose, idOf[name], sum, name))
	}
	var missing []string
	for name := range want {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	for _, name := range missing {
		fail("%s missing: the committed %s key %s has no probe (sign one at the key ceremony)", name, want[name], idOf[name])
	}
	sort.Strings(lines)
	for _, l := range lines {
		_, _ = fmt.Fprintln(stdout, l)
	}
	if fails > 0 {
		return 1
	}
	return 0
}
