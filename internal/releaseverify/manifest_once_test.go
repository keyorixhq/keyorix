package releaseverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// VerifyManifest compares the files with the manifest it is given and never opens
// dir/checksums.txt: a different list on disk, or none at all, changes nothing (#5536).
func TestVerifyManifest_UsesGivenContentNotDisk(t *testing.T) {
	dir := release(t)
	signed, err := ReadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(signed) != manifest(releaseFiles) {
		t.Fatalf("ReadManifest returned %q", signed)
	}

	// The file on disk now vouches for attacker content; the given manifest does not.
	write(t, dir, "keyorix_linux_amd64", "attacker build")
	swapped := strings.Replace(string(signed), digestHex("cli binary linux amd64"), digestHex("attacker build"), 1)
	write(t, dir, ChecksumsFile, swapped)
	if _, err := Verify(dir); err != nil {
		t.Fatalf("precondition: the swapped list on disk must verify by itself, got %v", err)
	}
	res, err := VerifyManifest(signed, dir)
	ve, ok := err.(*VerifyError)
	if !ok || len(ve.Problems) != 1 || ve.Problems[0].Name != "keyorix_linux_amd64" || ve.Problems[0].Status != StatusMismatch {
		t.Fatalf("want exactly keyorix_linux_amd64 MISMATCH against the given manifest, got %v %+v", err, res)
	}

	// No checksums.txt on disk at all: the given manifest is still all that is used.
	write(t, dir, "keyorix_linux_amd64", "cli binary linux amd64")
	if err := os.Remove(filepath.Join(dir, ChecksumsFile)); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyManifest(signed, dir); err != nil || len(res.Files) != len(releaseFiles) {
		t.Fatalf("want a pass from the given manifest alone, got %v %+v", err, res)
	}
}

func TestReadManifest_Refusals(t *testing.T) {
	t.Run("larger than the bound", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, ChecksumsFile, strings.Repeat("x", maxChecksumsSize+1))
		if _, err := ReadManifest(dir); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("want the size bound, got %v", err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		if _, err := ReadManifest(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("want not found, got %v", err)
		}
	})
	t.Run("not a directory", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		write(t, filepath.Dir(f), "file", "x")
		if _, err := ReadManifest(f); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("want not a directory, got %v", err)
		}
		if _, err := VerifyManifest([]byte(manifest(releaseFiles)), f); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("VerifyManifest: want not a directory, got %v", err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := release(t)
		real := filepath.Join(t.TempDir(), "real-checksums")
		if err := os.Rename(filepath.Join(dir, ChecksumsFile), real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, ChecksumsFile)); err != nil {
			t.Skipf("symlinks not available: %v", err)
		}
		if _, err := ReadManifest(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("want symlink refused, got %v", err)
		}
	})
}
