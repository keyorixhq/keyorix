package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// KEY-HYGIENE-1 F10: the KMS-wrapped KEK and the password provider's KEK salt
// are first-run key files like the sealed TPM blob, and are committed the same
// way (writeKeyFileAtomic: staging file, fsync, rename, directory fsync).
// faultyBlobStore (tpm_blob_write_test.go) stops that sequence at one step.

var keyFileFaults = []blobFault{
	{seam: "write", crash: true, short: 0},
	{seam: "write", crash: true, short: 7},
	{seam: "write", short: 7, err: syscall.EIO},
	{seam: "write", short: 5, err: syscall.ENOSPC},
	{seam: "rename", crash: true},
	{seam: "rename", err: syscall.EXDEV},
	{seam: "syncdir", crash: true},
	{seam: "syncdir", err: syscall.EIO},
}

func keyFileFaultName(f blobFault) string {
	if f.crash {
		return f.seam + "/crash"
	}
	return f.seam + "/" + f.err.Error()
}

type firstRunKeyFile struct {
	name string
	file string
	mk   func(dir string, store keyFileStore) KeyProvider
}

// A function, not a package-level var: a var initializer runs in every test of
// the package, and the MQ testreach lever then treats the file-touching
// constructors below as reaching every changed input.
func firstRunKeyFiles() []firstRunKeyFile {
	return []firstRunKeyFile{
		{"kms", "kek.kms", func(dir string, store keyFileStore) KeyProvider {
			p := NewKMSKeyProvider(&fakeKMS{tag: "cmk-A"}, "aws-kms", dir, "kek.kms")
			p.store = store
			return p
		}},
		{"password", "kek.salt", func(dir string, store keyFileStore) KeyProvider {
			p := NewPasswordKeyProviderWithIterations("first-run-passphrase", dir, "kek.salt", 1000)
			p.store = store
			return p
		}},
	}
}

// runFirstKEK runs one first-start KEK() against store and reports whether it
// "crashed".
func runFirstKEK(p KeyProvider) (kek []byte, err error, died bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crashed); !ok {
				panic(r)
			}
			died = true
		}
	}()
	kek, err = p.KEK()
	return kek, err, false
}

// TestFirstRunKeyFile_FaultLeavesNoTornFile: whatever step of the first write
// of the KMS-wrapped KEK or the KEK salt a crash or an error interrupts, the
// final path holds either nothing (before the rename) or the complete file,
// never a torn one; the next start comes up with no operator step and every
// later start derives the same KEK; no staging file is left behind.
func TestFirstRunKeyFile_FaultLeavesNoTornFile(t *testing.T) {
	for _, kf := range firstRunKeyFiles() {
		for _, f := range keyFileFaults {
			t.Run(kf.name+"/"+keyFileFaultName(f), func(t *testing.T) {
				dir := t.TempDir()
				kek, err, died := runFirstKEK(kf.mk(dir, faultyBlobStore{f: f}))
				if !died && err == nil {
					t.Fatal("the injected fault did not stop the first write")
				}
				if kek != nil {
					t.Fatal("an interrupted first write returned a KEK")
				}
				if f.seam != "syncdir" {
					if _, serr := os.Stat(filepath.Join(dir, kf.file)); !os.IsNotExist(serr) {
						t.Fatalf("a fault before the rename left a file at %s (stat err %v)", kf.file, serr)
					}
				}

				got, err := kf.mk(dir, nil).KEK()
				if err != nil {
					t.Fatalf("the next start did not recover: %v", err)
				}
				again, err := kf.mk(dir, nil).KEK()
				if err != nil || !bytes.Equal(again, got) {
					t.Fatalf("a later start does not derive the recovered KEK: %v", err)
				}
				ents, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				if len(ents) != 1 || ents[0].Name() != kf.file {
					names := []string{}
					for _, e := range ents {
						names = append(names, e.Name())
					}
					t.Fatalf("key directory after recovery = %v, want [%s]", names, kf.file)
				}
			})
		}
	}
}

// TestWriteKeyFileAtomic_FaultBeforeRenameKeepsOldFile: a failure between the
// staging write and the rename leaves a file already at the final path byte
// for byte as it was, and removes the staging file.
func TestWriteKeyFileAtomic_FaultBeforeRenameKeepsOldFile(t *testing.T) {
	old := []byte("old-key-file-content")
	for _, f := range []blobFault{
		{seam: "write", short: 3, err: syscall.EIO},
		{seam: "write", short: 3, err: syscall.ENOSPC},
		{seam: "rename", err: syscall.EXDEV},
	} {
		t.Run(keyFileFaultName(f), func(t *testing.T) {
			dir := t.TempDir()
			full := filepath.Join(dir, "kek.salt")
			if err := os.WriteFile(full, old, 0o600); err != nil {
				t.Fatal(err)
			}
			step, err := writeKeyFileAtomic(faultyBlobStore{f: f}, dir, "kek.salt", "kek.salt.init", []byte("new-key-file-content"))
			if err == nil || step != f.seam {
				t.Fatalf("step=%q err=%v, want a failure at %q", step, err, f.seam)
			}
			if got, rerr := os.ReadFile(full); rerr != nil || !bytes.Equal(got, old) {
				t.Fatalf("the old file changed: %q (%v)", got, rerr)
			}
			if _, serr := os.Stat(full + ".init"); !os.IsNotExist(serr) {
				t.Fatalf("the staging file was left behind (stat err %v)", serr)
			}
		})
	}
}
