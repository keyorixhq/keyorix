package release_test

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// binary-readback.sh keys must compare the trust-key lists a binary really
// embeds with the key files, and nothing else (READBACK-KEYS-1). The v0.98.0
// release rehearsal failed it on the server and airgap binaries: Go packs
// string literals without separators, and the neighbours "tls" "preferred"
// "allowAllFiles" "compress" read as one id=<44 base64> pair in the raw bytes.
// The fixture program below carries that exact byte run inside one literal
// that is not itself a key list, next to two -X key-list variables, and is
// built stripped and trimmed like a release binary for both release object
// formats (Mach-O, ELF).

const readbackFixture = `package main

import "fmt"

var upd, lic string

const dsnHelp = "mysql dsn options: tls=preferredallowallfilesallowAllFilescompress=true;"

func main() { fmt.Println(upd, lic, dsnHelp) }
`

func readbackKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func requireReadbackTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

// buildReadbackFixture builds the fixture for goos/goarch with the given
// -X values ("" leaves the variable empty) and returns the binary's path.
func buildReadbackFixture(t *testing.T, src, goos, goarch, upd, lic string) string {
	t.Helper()
	ldflags := "-s -w"
	if upd != "" {
		ldflags += " -X main.upd=" + upd
	}
	if lic != "" {
		ldflags += " -X main.lic=" + lic
	}
	out := filepath.Join(t.TempDir(), "fixture-"+goos+"-"+goarch)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", out, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture %s/%s: %v\n%s", goos, goarch, err, b)
	}
	return out
}

func writeKeyFiles(t *testing.T, update, license []string) string {
	t.Helper()
	dir := t.TempDir()
	for name, lines := range map[string][]string{"update.pub": update, "license.pub": license} {
		body := strings.Join(lines, "\n")
		if body != "" {
			body += "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBinaryReadbackKeysReadsOnlyEmbeddedLists(t *testing.T) {
	requireReadbackTools(t)
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module readbackfixture\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(readbackFixture), 0o600); err != nil {
		t.Fatal(err)
	}

	u1, u2, l1 := "upd-a="+readbackKey(1), "upd-b="+readbackKey(40), "lic-a="+readbackKey(80)
	u1wrong, u3, extra := "upd-a="+readbackKey(120), "upd-c="+readbackKey(160), "rogue="+readbackKey(200)

	good := map[string]string{
		"darwin": buildReadbackFixture(t, src, "darwin", "arm64", u1+","+u2, l1),
		"linux":  buildReadbackFixture(t, src, "linux", "amd64", u1+","+u2, l1),
	}
	extraBin := buildReadbackFixture(t, src, "linux", "amd64", extra+","+u1+","+u2, l1)
	keyless := buildReadbackFixture(t, src, "linux", "amd64", "", "")
	malformed := buildReadbackFixture(t, src, "linux", "amd64", "upd-a=QUJDREVGR0hJSktMTU5PUA==", "")

	// A key line may end in @YYYY-MM-DD (the last day the key is trusted).
	d1, d2 := u1+"@2028-06-30", u2+"@2029-01-31"
	dated := buildReadbackFixture(t, src, "linux", "amd64", d1+","+u2, l1)
	datedBoth := buildReadbackFixture(t, src, "linux", "amd64", d1+","+d2, l1+"@2030-12-31")
	badDate := buildReadbackFixture(t, src, "linux", "amd64", u1+"@2028-6-30,"+u2, l1)
	notADay := buildReadbackFixture(t, src, "linux", "amd64", u1+"@2028-02-30,"+u2, l1)
	emptySuffix := buildReadbackFixture(t, src, "linux", "amd64", u1+"@,"+u2, l1)
	junkSuffix := buildReadbackFixture(t, src, "linux", "amd64", u1+"@soon,"+u2, l1)

	files := writeKeyFiles(t, []string{u1, u2}, []string{l1})
	empty := writeKeyFiles(t, nil, nil)

	cases := []struct {
		name string
		bin  string
		keys string
		want int
		msg  string // required in the output when set
	}{
		{"expected keys plus an unrelated pair-shaped literal pass (Mach-O)", good["darwin"], files, 0, ""},
		{"expected keys plus an unrelated pair-shaped literal pass (ELF)", good["linux"], files, 0, ""},
		{"a wrong key value fails", good["linux"], writeKeyFiles(t, []string{u1wrong, u2}, []string{l1}), 1, ""},
		{"a key in the files but missing from the binary fails", good["linux"], writeKeyFiles(t, []string{u1, u2, u3}, []string{l1}), 1, ""},
		{"an extra trust key embedded in the binary fails", extraBin, files, 1, ""},
		{"embedded keys against empty key files fail", good["linux"], empty, 1, ""},
		{"a keyless binary against key files fails", keyless, files, 1, ""},
		{"a keyless binary matches empty key files", keyless, empty, 0, ""},
		{"a malformed embedded list fails", malformed, empty, 1, ""},
		{"a dated key beside an undated one matches the same dated files", dated, writeKeyFiles(t, []string{d1, u2}, []string{l1}), 0, ""},
		{"every key dated, update and license, matches", datedBoth, writeKeyFiles(t, []string{d1, d2}, []string{l1 + "@2030-12-31"}), 0, ""},
		{"a date embedded but absent from the files fails", dated, files, 1, ""},
		{"a date in the files but absent from the binary fails", good["linux"], writeKeyFiles(t, []string{d1, u2}, []string{l1}), 1, ""},
		{"a different date fails", dated, writeKeyFiles(t, []string{u1 + "@2028-07-01", u2}, []string{l1}), 1, ""},
		{"a non-padded date is refused with a clear message", badDate, files, 2, "validity suffix \"@2028-6-30\""},
		{"a date that is not a calendar day is refused", notADay, files, 2, "not a calendar date"},
		{"an empty suffix is refused with a clear message", emptySuffix, files, 2, "validity suffix \"@\""},
		{"a non-date suffix is refused with a clear message", junkSuffix, files, 2, "want @YYYY-MM-DD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := exec.Command("bash", "./binary-readback.sh", "keys", tc.bin, tc.keys).CombinedOutput()
			got := 0
			if err != nil {
				ee, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("run: %v", err)
				}
				got = ee.ExitCode()
			}
			if got != tc.want {
				t.Fatalf("exit %d, want %d\n%s", got, tc.want, out)
			}
			if tc.want == 1 && !strings.Contains(string(out), "keys DIFFER") {
				t.Fatalf("exit 1 without a DIFFER report:\n%s", out)
			}
			if strings.Contains(string(out), "allowAllFiles") {
				t.Fatalf("the unrelated literal was read as a key list:\n%s", out)
			}
		})
	}
}
