package releaseverify

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var releaseFiles = map[string]string{
	"keyorix_linux_amd64":          "cli binary linux amd64",
	"keyorix_darwin_arm64":         "cli binary darwin arm64",
	"keyorix-server_linux_amd64":   "server binary",
	"keyorix_linux_amd64.sbom.cdx": `{"bomFormat":"CycloneDX"}`,
}

func digestHex(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

// manifest renders files as sha256sum text mode would, sorted by name.
func manifest(files map[string]string) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", digestHex(files[n]), n)
	}
	return b.String()
}

// release writes releaseFiles and a matching checksums.txt into a new directory.
func release(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range releaseFiles {
		write(t, dir, n, c)
	}
	write(t, dir, ChecksumsFile, manifest(releaseFiles))
	return dir
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// problems maps file name -> status for the findings Verify reported.
func problems(t *testing.T, dir string) map[string]string {
	t.Helper()
	res, err := Verify(dir)
	if err == nil {
		t.Fatalf("Verify passed, want a failure; files: %+v", res.Files)
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("want *VerifyError, got %T: %v", err, err)
	}
	got := map[string]string{}
	for _, p := range ve.Problems {
		got[p.Name] = p.Status
	}
	return got
}

func TestVerify_Valid(t *testing.T) {
	dir := release(t)
	res, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(res.Files) != len(releaseFiles) {
		t.Fatalf("got %d results, want %d", len(res.Files), len(releaseFiles))
	}
	for _, f := range res.Files {
		if f.Status != StatusOK {
			t.Errorf("%s: %s", f.Name, f.Status)
		}
	}
	if res.SignatureVerified {
		t.Fatal("SignatureVerified must stay false: this package does not verify the signature")
	}
}

func TestVerify_ReorderedManifestStillVerifies(t *testing.T) {
	dir := release(t)
	lines := strings.Split(strings.TrimSuffix(manifest(releaseFiles), "\n"), "\n")
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	write(t, dir, ChecksumsFile, strings.Join(lines, "\n")+"\n")
	if _, err := Verify(dir); err != nil {
		t.Fatalf("a reordered manifest lists the same files and must verify: %v", err)
	}
}

func TestVerify_NoTrailingNewlineVerifies(t *testing.T) {
	dir := release(t)
	write(t, dir, ChecksumsFile, strings.TrimSuffix(manifest(releaseFiles), "\n"))
	if _, err := Verify(dir); err != nil {
		t.Fatalf("sha256sum output cut after the last line is still complete: %v", err)
	}
}

func TestVerify_SignatureFilesAllowedUnlisted(t *testing.T) {
	dir := release(t)
	for _, n := range []string{"checksums.txt.sig", "checksums.txt.pem", "checksums.txt.sigstore.json", "checksums.txt.bundle"} {
		write(t, dir, n, "signature material")
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("signature files are not covered by checksums.txt and must be allowed: %v", err)
	}
}

func TestVerify_Failures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, dir string)
		want   map[string]string
	}{
		{"tampered: one byte changed", func(t *testing.T, dir string) {
			write(t, dir, "keyorix_linux_amd64", "cli binary linux amd6X")
		}, map[string]string{"keyorix_linux_amd64": StatusMismatch}},
		{"tampered: same length, other content", func(t *testing.T, dir string) {
			write(t, dir, "keyorix-server_linux_amd64", strings.Repeat("x", len(releaseFiles["keyorix-server_linux_amd64"])))
		}, map[string]string{"keyorix-server_linux_amd64": StatusMismatch}},
		{"truncated artifact", func(t *testing.T, dir string) {
			write(t, dir, "keyorix_darwin_arm64", "cli binary darwin")
		}, map[string]string{"keyorix_darwin_arm64": StatusMismatch}},
		{"empty artifact", func(t *testing.T, dir string) {
			write(t, dir, "keyorix_darwin_arm64", "")
		}, map[string]string{"keyorix_darwin_arm64": StatusMismatch}},
		{"missing artifact", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "keyorix_darwin_arm64")); err != nil {
				t.Fatal(err)
			}
		}, map[string]string{"keyorix_darwin_arm64": StatusMissing}},
		{"extra file", func(t *testing.T, dir string) {
			write(t, dir, "keyorix_windows_amd64.exe", "not in the manifest")
		}, map[string]string{"keyorix_windows_amd64.exe": StatusExtra}},
		{"extra directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "extras"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, map[string]string{"extras": StatusExtra}},
		{"artifact is a symlink to identical content", func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "real")
			if err := os.WriteFile(target, []byte(releaseFiles["keyorix_linux_amd64"]), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "keyorix_linux_amd64")
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlinks not available: %v", err)
			}
		}, map[string]string{"keyorix_linux_amd64": StatusRefused}},
		{"signature file is a symlink", func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(dir, "keyorix_linux_amd64"), filepath.Join(dir, "checksums.txt.sig")); err != nil {
				t.Skipf("symlinks not available: %v", err)
			}
		}, map[string]string{"checksums.txt.sig": StatusRefused}},
		{"several problems are all reported", func(t *testing.T, dir string) {
			write(t, dir, "keyorix_linux_amd64", "tampered")
			write(t, dir, "stray", "x")
			if err := os.Remove(filepath.Join(dir, "keyorix_darwin_arm64")); err != nil {
				t.Fatal(err)
			}
		}, map[string]string{"keyorix_linux_amd64": StatusMismatch, "stray": StatusExtra, "keyorix_darwin_arm64": StatusMissing}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := release(t)
			tc.mutate(t, dir)
			got := problems(t, dir)
			if len(got) != len(tc.want) {
				t.Fatalf("problems = %v, want %v", got, tc.want)
			}
			for n, s := range tc.want {
				if got[n] != s {
					t.Errorf("%s: status %q, want %q (all: %v)", n, got[n], s, got)
				}
			}
		})
	}
}

func TestVerify_ChecksumsFileSymlinkRefused(t *testing.T) {
	dir := release(t)
	real := filepath.Join(t.TempDir(), "real-checksums")
	if err := os.Rename(filepath.Join(dir, ChecksumsFile), real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, ChecksumsFile)); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked checksums.txt must be refused, got %v", err)
	}
}

func TestVerify_ManifestProblems(t *testing.T) {
	good := digestHex("cli binary linux amd64")
	tests := []struct {
		name     string
		manifest string
		wantErr  string
	}{
		{"empty file", "", "lists no files"},
		{"blank line", good + "  keyorix_linux_amd64\n\n", "blank line"},
		{"duplicate name", good + "  keyorix_linux_amd64\n" + good + "  keyorix_linux_amd64\n", "listed twice"},
		{"duplicate differing by case", good + "  keyorix_linux_amd64\n" + good + "  KEYORIX_LINUX_AMD64\n", "listed twice"},
		{"traversal ../", good + "  ../keyorix_linux_amd64\n", "path separator"},
		{"traversal nested", good + "  a/../../keyorix_linux_amd64\n", "path separator"},
		{"traversal ..", good + "  ..\n", "not a file"},
		{"traversal .", good + "  .\n", "not a file"},
		{"absolute name", good + "  /etc/passwd\n", "absolute"},
		{"windows separator", good + "  ..\\keyorix_linux_amd64\n", "path separator"},
		{"subdirectory name", good + "  sub/keyorix_linux_amd64\n", "path separator"},
		{"drive or stream", good + "  C:keyorix\n", "':'"},
		{"name with space", good + "  my file\n", "space"},
		{"binary mode", good + " *keyorix_linux_amd64\n", "two spaces"},
		{"single space", good + " keyorix_linux_amd64\n", "two spaces"},
		{"uppercase digest", strings.ToUpper(good) + "  keyorix_linux_amd64\n", "lowercase hex"},
		{"short digest", good[:63] + "  keyorix_linux_amd64\n", "two spaces"},
		{"non-hex digest", strings.Repeat("g", 64) + "  keyorix_linux_amd64\n", "lowercase hex"},
		{"CRLF", good + "  keyorix_linux_amd64\r\n", "control"},
		{"NUL in name", good + "  keyorix\x00x\n", "control"},
		{"C1 control (single-byte CSI) in name", good + "  a\u009b2J\n", "control"},
		{"bidi override in name", good + "  a\u202egpj.exe\n", "control"},
		{"no-break space in name", good + "  a b\n", "control"},
		{"truncated mid-line", good + "  keyorix_linux_amd64\n" + good[:20], "line too short"},
		{"lists itself", good + "  checksums.txt\n", "lists itself"},
		{"digest only", good + "\n", "line too short"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := release(t)
			write(t, dir, ChecksumsFile, tc.manifest)
			res, err := Verify(dir)
			if err == nil {
				t.Fatalf("Verify passed on a bad manifest: %+v", res)
			}
			if _, isVerify := err.(*VerifyError); isVerify {
				t.Fatalf("a bad manifest must be an error before any file is judged, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

// A manifest line that names a file outside the directory must never make Verify
// read that file, even when the digest is right.
func TestVerify_TraversalNeverReadsOutside(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "rel")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, parent, "outside", "secret outside the release")
	write(t, dir, ChecksumsFile, digestHex("secret outside the release")+"  ../outside\n")
	if _, err := Verify(dir); err == nil {
		t.Fatal("a ../ name with a valid digest must still be refused")
	}
}

func TestVerify_DirectoryProblems(t *testing.T) {
	if _, err := Verify(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("a missing directory must fail")
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(file); err == nil {
		t.Error("a file given as the directory must fail")
	}
	if _, err := Verify(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("a directory without checksums.txt must fail, got %v", err)
	}
}

func TestVerifyError_Summary(t *testing.T) {
	e := &VerifyError{Problems: []FileResult{{Status: StatusMismatch}, {Status: StatusMismatch}, {Status: StatusExtra}}}
	if got, want := e.Summary(), "2 mismatch, 1 extra"; got != want {
		t.Fatalf("Summary = %q, want %q", got, want)
	}
}
