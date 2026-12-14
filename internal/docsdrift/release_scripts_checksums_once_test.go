package docsdrift

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// RELEASE-SCRIPTS-ONCE-1 (the shell twin of #5536). A shell verifier that checks the signature of
// checksums.txt on one read and takes the hashes from another read can be fed A, then B, then A
// again: it prints "verified" next to a list the signature does not cover. The fix in all three
// scripts is the same shape: copy the manifest ONCE into a private file, hand that copy to
// `cosign verify-blob`, and never read the original path again.
//
// checksumsReadOnceViolations enforces that shape on the text of one script. A script that calls
// verify-blob must
//  1. copy a checksums manifest (`cp <src> <dst>`) BEFORE the verify-blob call,
//  2. not pass <src> to verify-blob, and
//  3. not mention <src> on any later non-comment line except `rm` (the original may be deleted), and
//  4. when <src> is <dir>/<base>, not read <base> by its bare name on a later line that runs in <dir>
//     (cd <dir> on the line or in an enclosing ( cd <dir> ... ) block; message lines are ignored).
//
// It reads text, not behaviour: the behaviour is proven by scripts/release/verify-release-once-selftest.sh,
// scripts/release/install-sh-selftest.sh and scripts/airgap-proof/prepare-connected-once-selftest.sh, which
// TestShellVerifiersChecksumsOnceSelfTests runs in the default go test.
// What it does not see: a read through another variable that points at the same file, and any script
// that verifies a signature without cosign verify-blob (integrations/github-action/entrypoint.sh verifies
// none and reads once; it is a product decision, not this guard's).
var (
	verifyBlobCall = regexp.MustCompile(`\bverify-blob\b`)
	manifestCopy   = regexp.MustCompile(`(?i)(?:^|[\s(&;])cp\s+(?:-\w+\s+)?("[^"]*checksums[^"]*"|\S*checksums\S*)\s+("[^"]+"|\S+)`)
)

// scriptLines returns the non-comment lines of a shell script with backslash continuations joined.
func scriptLines(src string) []string {
	var out []string
	var cur string
	for l := range strings.SplitSeq(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if head, ok := strings.CutSuffix(l, "\\"); ok {
			cur += head + " "
			continue
		}
		out = append(out, cur+l)
		cur = ""
	}
	return out
}

func checksumsReadOnceViolations(name, src string) []string {
	lines := scriptLines(src)
	blobAt := -1
	var blob string
	for i, l := range lines {
		if !verifyBlobCall.MatchString(l) || strings.HasPrefix(strings.TrimSpace(l), "echo") {
			continue
		}
		// the blob is the last argument of the call (flags come first)
		fields := strings.Fields(strings.SplitN(l, "||", 2)[0])
		blobAt, blob = i, strings.Trim(fields[len(fields)-1], `")`)
		break
	}
	if blobAt < 0 {
		return nil
	}
	var bad []string
	copyAt, src0 := -1, ""
	for i := 0; i < blobAt; i++ {
		if m := manifestCopy.FindStringSubmatch(lines[i]); m != nil {
			copyAt, src0 = i, strings.Trim(m[1], `"`)
		}
	}
	if copyAt < 0 {
		return []string{name + ": calls cosign verify-blob but makes no private copy of the checksums manifest before it (cp <manifest> <copy>)"}
	}
	if strings.Trim(blob, `"`) == src0 {
		bad = append(bad, name+": cosign verify-blob is handed the original manifest "+src0+", not the private copy")
	}
	// the path as a whole word: "$D/checksums.txt" is not "$D/checksums.txt.pem". Quotes are dropped on
	// both sides so "$W/dl/checksums.txt" and "$W"/dl/checksums.txt are the same path.
	plain := strings.ReplaceAll(src0, `"`, "")
	same := regexp.MustCompile(regexp.QuoteMeta(plain) + `($|[^\w.])`)
	// A relative read: when the original is <dir>/<base>, a line that runs in <dir> (cd <dir> on the line, or
	// inside a ( cd <dir> ... ) block that began earlier) and names <base> as a standalone word reads the
	// original too. This is the shape prepare-connected.sh had before the fix:
	// (cd "$W/dl" && sha256sum -c checksums.txt).
	var cdDir, bare *regexp.Regexp
	var dir, base string
	if i := strings.LastIndex(plain, "/"); i > 0 {
		dir, base = plain[:i], plain[i+1:]
		cdDir = regexp.MustCompile(`\bcd\s+` + regexp.QuoteMeta(dir) + `(/|[\s;&)]|$)`)
		bare = regexp.MustCompile(`(^|[\s=(])` + regexp.QuoteMeta(base) + `($|[^\w./])`)
	}
	otherCd := regexp.MustCompile(`\bcd\s`)
	inDir, scope, depth := false, 0, 0 // scope -1: a bare cd that lasts to the next cd; else the paren depth that ends it
	for i := copyAt + 1; i < len(lines); i++ {
		l := strings.ReplaceAll(lines[i], `"`, "")
		trim := strings.TrimSpace(l)
		if same.MatchString(l) && !strings.HasPrefix(trim, "rm ") {
			bad = append(bad, name+": reads the original manifest "+src0+" again after the private copy: "+strings.TrimSpace(lines[i]))
		}
		if cdDir == nil {
			continue
		}
		opens, closes := strings.Count(l, "("), strings.Count(l, ")")
		cdHere := cdDir.MatchString(l)
		switch {
		case cdHere && opens > closes:
			inDir, scope = true, depth
		case cdHere && opens == 0 && closes == 0:
			inDir, scope = true, -1
		case !cdHere && otherCd.MatchString(l) && scope == -1:
			inDir = false
		}
		depth += opens - closes
		// message lines name the file in prose; rm may delete the original
		if (inDir || cdHere) && bare.MatchString(l) && !shellMessageLine.MatchString(trim) && !strings.HasPrefix(trim, "rm ") && !same.MatchString(l) {
			bad = append(bad, name+": reads the original manifest "+src0+" again by its relative name "+base+" inside "+dir+" after the private copy: "+strings.TrimSpace(lines[i]))
		}
		if inDir && scope >= 0 && depth <= scope {
			inDir = false
		}
	}
	return bad
}

// shellMessageLine matches a line that only prints text (it may mention checksums.txt without reading it).
var shellMessageLine = regexp.MustCompile(`^\(?\s*(say|log|info|echo|printf)\b`)

// shellScriptsWithVerifyBlob lists the repository's shell scripts that run cosign verify-blob, minus
// the self-tests and test fixtures that deliberately contain stub calls.
func shellScriptsWithVerifyBlob(t testing.TB) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "tmp", ".scratch", "vendor", "test", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		if !strings.HasSuffix(base, ".sh") || strings.Contains(base, "selftest") || strings.HasSuffix(base, "_test.sh") {
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- walks the repository checkout
		if err != nil {
			return err
		}
		for _, l := range scriptLines(string(b)) {
			if verifyBlobCall.MatchString(l) && !strings.HasPrefix(strings.TrimSpace(l), "echo") {
				rel, _ := filepath.Rel(root, p)
				out[filepath.ToSlash(rel)] = string(b)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestShellVerifiersReadChecksumsOnce(t *testing.T) {
	scripts := shellScriptsWithVerifyBlob(t)
	// not vacuous: the three verifiers this guard exists for must be in the scan
	for _, want := range []string{"install.sh", "scripts/release/verify-release.sh", "scripts/airgap-proof/prepare-connected.sh"} {
		if _, ok := scripts[want]; !ok {
			t.Errorf("%s is not among the scripts that call cosign verify-blob: the guard no longer sees it", want)
		}
	}
	for name, src := range scripts {
		for _, v := range checksumsReadOnceViolations(name, src) {
			t.Error(v)
		}
	}
}

// TestShellVerifiersReadChecksumsOnce_RedOnPreFixShapes feeds the guard the shapes of the three
// scripts as they were before RELEASE-SCRIPTS-ONCE-1 (each must be reported) and the fixed shapes
// (none must be).
func TestShellVerifiersReadChecksumsOnce_RedOnPreFixShapes(t *testing.T) {
	preFix := map[string]string{
		// install.sh: the downloaded file is the blob and is read again by awk
		"install.sh": "curl -o \"$TMP_CHECKSUMS\" url\ncosign verify-blob \\\n --certificate \"$PEM\" \\\n \"$TMP_CHECKSUMS\" || error x\nEXPECTED=$(awk '$2==n {print $1}' \"$TMP_CHECKSUMS\")\n",
		// verify-release.sh: verify-blob and the later reads open the release directory's own file
		"verify-release.sh": "cosign verify-blob --certificate c --signature s \"$ASSETS_DIR/checksums.txt\"\nawk '{print $2}' \"$ASSETS_DIR/checksums.txt\"\n",
		// prepare-connected.sh: verify-blob and sha256sum -c read the download by its bare name inside cd "$W/dl",
		// checksum-names.sh by its full path; the copy comes last (the exact text on origin/main)
		"prepare-connected.sh": "(\n\tcd \"$W/dl\"\n\t\"$W/tools/cosign\" verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig --certificate-oidc-issuer \"$ISS\" checksums.txt\n)\n\"$HERE/checksum-names.sh\" \"$W/dl/checksums.txt\" >\"$W/dl.names\"\n(cd \"$W/dl\" && sha256sum -c checksums.txt)\ncp \"$W/dl/checksums.txt\" \"$S/\"\n",
	}
	for name, src := range preFix {
		if len(checksumsReadOnceViolations(name, src)) == 0 {
			t.Errorf("%s: the pre-fix shape was not reported", name)
		}
	}
	fixed := map[string]string{
		"install.sh":           "curl -o \"$TMP_CHECKSUMS_DL\" url\n(umask 077 && cp \"$TMP_CHECKSUMS_DL\" \"$TMP_CHECKSUMS\" && chmod 600 \"$TMP_CHECKSUMS\")\nrm -f \"$TMP_CHECKSUMS_DL\"\ncosign verify-blob --certificate p \\\n \"$TMP_CHECKSUMS\" || error x\nawk '{print}' \"$TMP_CHECKSUMS\"\n",
		"verify-release.sh":    "(umask 077 && cp \"$ASSETS_DIR/checksums.txt\" \"$copy\")\ncosign verify-blob --certificate c \"$CHECKSUMS_COPY\"\nawk '{print $2}' \"$CHECKSUMS_COPY\"\n",
		"prepare-connected.sh": "cp \"$W/dl/checksums.txt\" \"$CHK\"\n# the download \"$W/dl/checksums.txt\" is not read again\ncosign verify-blob --certificate p \"$CHK\"\nchecksum-names.sh \"$CHK\"\n",
	}
	for name, src := range fixed {
		if v := checksumsReadOnceViolations(name, src); len(v) != 0 {
			t.Errorf("%s: the fixed shape was reported: %v", name, v)
		}
	}
}

// TestShellVerifiersReadChecksumsOnce_RedOnPartialReverts takes the real, fixed prepare-connected.sh and
// puts back ONE of the pre-fix reads at a time. Each must be reported, and the unmodified script must not
// be. This is the case a whole-script revert test cannot cover: the guard has to see the single line.
func TestShellVerifiersReadChecksumsOnce_RedOnPartialReverts(t *testing.T) {
	const name = "scripts/airgap-proof/prepare-connected.sh"
	b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(name))) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if v := checksumsReadOnceViolations(name, src); len(v) != 0 {
		t.Fatalf("the unmodified script is reported: %v", v)
	}
	for _, m := range []struct{ label, from, to string }{
		{"step 2 hash check back to the relative read", `(cd "$W/dl" && sha256sum -c "$CHK")`, `(cd "$W/dl" && sha256sum -c checksums.txt)`},
		{"step 2 name list back to a relative read", `"$HERE/checksum-names.sh" "$CHK"`, `(cd "$W/dl" && "$HERE/checksum-names.sh" checksums.txt)`},
		{"step 2 name list back to the download path", `"$HERE/checksum-names.sh" "$CHK"`, `"$HERE/checksum-names.sh" "$W/dl/checksums.txt"`},
		{"bundle copy back to the download (quoting variant)", `cp "$CHK" "$S/checksums.txt"`, `cp "$W"/dl/checksums.txt "$S/checksums.txt"`},
		{"cosign verify-blob back to the relative name", `--certificate-oidc-issuer "$ISS" "$CHK"`, `--certificate-oidc-issuer "$ISS" checksums.txt`},
	} {
		if !strings.Contains(src, m.from) {
			t.Fatalf("%s: the line to mutate is not in %s any more: %q", m.label, name, m.from)
		}
		mutated := strings.Replace(src, m.from, m.to, 1)
		if len(checksumsReadOnceViolations(name, mutated)) == 0 {
			t.Errorf("%s: not reported (%q -> %q)", m.label, m.from, m.to)
		}
	}
}

// TestShellVerifiersChecksumsOnceSelfTests runs the three behavioural selftests, which swap checksums.txt
// between reads and prove the tampered file is refused. They were not run by anything before; the text
// guard above cannot see a read it has no pattern for, these can. They need no network and no cosign
// (a stub stands in); a selftest that lacks a tool it needs exits 3 and is skipped with that reason.
func TestShellVerifiersChecksumsOnceSelfTests(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	root := repoRoot(t)
	for _, rel := range []string{
		"scripts/release/verify-release-once-selftest.sh",
		"scripts/release/install-sh-selftest.sh",
		"scripts/airgap-proof/prepare-connected-once-selftest.sh",
	} {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			cmd := exec.Command(bash, filepath.Join(root, filepath.FromSlash(rel))) // #nosec G204 -- fixed in-repo script path
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 3 {
				t.Skipf("%s needs a tool this machine lacks: %s", rel, strings.TrimSpace(string(out)))
			}
			if err != nil {
				t.Fatalf("%s failed: %v\n%s", rel, err, out)
			}
		})
	}
}
