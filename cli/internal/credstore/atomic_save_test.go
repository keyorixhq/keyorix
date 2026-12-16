//go:build unix

package credstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSave_CrashPointsLeaveCompleteOldFileAndNoTemp interrupts Save at each write step and
// checks the credentials file still holds the complete OLD credentials and no temp file is
// left. Does NOT verify: durability across a real power loss (no fsync of the directory),
// nor a kill -9 between create and cleanup, which can strand a .credentials-*.tmp file
// (never the credentials file itself).
func TestSave_CrashPointsLeaveCompleteOldFileAndNoTemp(t *testing.T) {
	boom := errors.New("injected crash")
	steps := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"after-create", func(t *testing.T) { failStep(t, "after-create", boom) }},
		{"partial-write", func(t *testing.T) {
			orig := writeTempCredentials
			t.Cleanup(func() { writeTempCredentials = orig })
			writeTempCredentials = func(f *os.File, data []byte) error {
				_, _ = f.Write(data[:len(data)/2])
				return boom
			}
		}},
		{"before-sync", func(t *testing.T) { failStep(t, "before-sync", boom) }},
		{"before-rename", func(t *testing.T) { failStep(t, "before-rename", boom) }},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewFileStore(filepath.Join(dir, "credentials.yaml"))
			old := Credentials{ServerURL: "https://old.example", Token: "old-token"}
			if err := s.Save(old); err != nil {
				t.Fatalf("seed Save: %v", err)
			}
			st.setup(t)
			err := s.Save(Credentials{ServerURL: "https://new.example", Token: "new-token"})
			if err == nil {
				t.Fatal("Save succeeded although the write step was interrupted")
			}
			got, lerr := s.Load()
			if lerr != nil {
				t.Fatalf("Load after interrupted Save: %v (file torn or empty)", lerr)
			}
			if got != old {
				t.Fatalf("file holds %+v after interrupted Save, want the complete old %+v", got, old)
			}
			ents, _ := os.ReadDir(dir)
			for _, e := range ents {
				if e.Name() != "credentials.yaml" {
					t.Errorf("leftover file %q after interrupted Save", e.Name())
				}
			}
		})
	}
}

// TestSave_FirstSaveInterruptedLeavesNoFile: no old file, an interrupted Save must leave
// neither a credentials file nor a temp file.
func TestSave_FirstSaveInterruptedLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	s := NewFileStore(filepath.Join(dir, "credentials.yaml"))
	failStep(t, "before-rename", errors.New("injected crash"))
	if err := s.Save(Credentials{Token: "t"}); err == nil {
		t.Fatal("Save succeeded although interrupted")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("directory not empty after interrupted first Save: %v", ents)
	}
}

// TestSave_ReplacesSymlinkWithoutFollowing: a symlink planted at the credentials path is
// replaced, never written through; its target is untouched and the result is 0600.
func TestSave_ReplacesSymlinkWithoutFollowing(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.yaml")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	s := NewFileStore(path)
	if err := s.Save(Credentials{Token: "t"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if b, _ := os.ReadFile(target); !strings.Contains(string(b), "untouched") || strings.Contains(string(b), "token") {
		t.Fatalf("symlink target was written through: %q", b)
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("credentials path after Save: %v, %v", fi, err)
	}
}

func failStep(t *testing.T, step string, err error) {
	t.Helper()
	orig := atomicStep
	t.Cleanup(func() { atomicStep = orig })
	atomicStep = func(s string) error {
		if s == step {
			return err
		}
		return nil
	}
}
