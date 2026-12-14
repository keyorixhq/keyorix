package docsdrift

import (
	"io/fs"
	"os"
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
//  3. not mention <src> on any later non-comment line except `rm` (the original may be deleted).
//
// It reads text, not behaviour: the behaviour is proven by scripts/release/verify-release-once-selftest.sh,
// scripts/release/install-sh-selftest.sh and scripts/airgap-proof/prepare-connected-once-selftest.sh.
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
	for _, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if strings.HasSuffix(l, "\\") {
			cur += strings.TrimSuffix(l, "\\") + " "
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
	// the path as a whole word: "$D/checksums.txt" is not "$D/checksums.txt.pem"
	same := regexp.MustCompile(regexp.QuoteMeta(src0) + `($|[^\w.])`)
	for i := copyAt + 1; i < len(lines); i++ {
		l := lines[i]
		if same.MatchString(l) && !strings.HasPrefix(strings.TrimSpace(l), "rm ") {
			bad = append(bad, name+": reads the original manifest "+src0+" again after the private copy: "+strings.TrimSpace(l))
		}
	}
	return bad
}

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
		// prepare-connected.sh: verify-blob, checksum-names.sh and sha256sum -c read the download; the copy comes last
		"prepare-connected.sh": "cosign verify-blob --certificate p --signature s \"$W/dl/checksums.txt\"\nchecksum-names.sh \"$W/dl/checksums.txt\"\ncp \"$W/dl/checksums.txt\" \"$S/checksums.txt\"\n",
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
