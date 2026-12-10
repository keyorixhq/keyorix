package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Durable first seal (design-rd-tpm-seal T4, T5; failure matrix rows 1 and 3):
// the sealed blob is written to <blob>.pending, fsynced, renamed over the final
// path and the directory fsynced. faultyBlobStore stops that sequence at one
// step, either with an error (the process lives on) or with a simulated crash
// (a panic, so none of the provider's cleanup runs, as after a power cut).

type blobFault struct {
	seam  string // "write", "rename" or "syncdir"
	crash bool   // true: die at the seam; false: return err
	short int    // bytes of data the write seam writes before stopping
	err   error
}

type crashed struct{ seam string }

type faultyBlobStore struct {
	osKeyFileStore
	f blobFault
}

func (s faultyBlobStore) stop(seam string) error {
	if s.f.seam != seam {
		return nil
	}
	if s.f.crash {
		panic(crashed{seam})
	}
	return s.f.err
}

func (s faultyBlobStore) writeSync(baseDir, rel string, data []byte) error {
	if s.f.seam == "write" {
		// A torn write: part of the data reaches the file, then the write stops.
		if err := os.WriteFile(filepath.Join(baseDir, rel), data[:min(s.f.short, len(data))], 0o600); err != nil {
			return err
		}
		return s.stop("write")
	}
	return s.osKeyFileStore.writeSync(baseDir, rel, data)
}

func (s faultyBlobStore) rename(oldFull, newFull string) error {
	if err := s.stop("rename"); err != nil {
		return err
	}
	return s.osKeyFileStore.rename(oldFull, newFull)
}

func (s faultyBlobStore) syncDir(dir string) error {
	if err := s.stop("syncdir"); err != nil {
		return err
	}
	return s.osKeyFileStore.syncDir(dir)
}

// runFirstSeal runs one first-boot KEK() against the faulty store and reports
// whether it "crashed".
func runFirstSeal(t *testing.T, dir string, seed int64, f blobFault) (kek []byte, err error, died bool) {
	t.Helper()
	p := newTPMProvider(t, dir, seed)
	p.store = faultyBlobStore{f: f}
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

// TestTPMInit_TornBlobWrite_NextStartRecovers: whatever step of the first
// seal a crash or an error interrupts, the next start comes up with no
// operator step, and the KEK it returns is the one every later start unseals.
// The key directory then holds exactly the blob: no .pending is left behind.
func TestTPMInit_TornBlobWrite_NextStartRecovers(t *testing.T) {
	const seed = 61
	for _, f := range []blobFault{
		{seam: "write", crash: true, short: 0},
		{seam: "write", crash: true, short: 7},
		{seam: "write", short: 7, err: syscall.EIO},
		{seam: "rename", crash: true},
		{seam: "rename", err: syscall.EXDEV},
		{seam: "syncdir", crash: true},
		{seam: "syncdir", err: syscall.EIO},
	} {
		name := f.seam
		if f.crash {
			name += "/crash"
		} else {
			name += "/error"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			kek, err, died := runFirstSeal(t, dir, seed, f)
			if !died && err == nil {
				t.Fatal("the injected fault did not stop the first seal")
			}
			if kek != nil {
				t.Fatal("an interrupted first seal returned a KEK")
			}
			if !died && tpmClassOf(err) != "blob-write-failed" {
				t.Fatalf("class = %q, want blob-write-failed; error: %v", tpmClassOf(err), err)
			}
			if f.seam != "syncdir" {
				// Before the rename nothing may exist at the final path.
				if _, serr := os.Stat(filepath.Join(dir, "kek.tpm")); !os.IsNotExist(serr) {
					t.Fatalf("a fault before the rename left a file at the final path (stat err %v)", serr)
				}
			}

			// Next start: no DEK was written (KEK() never returned a key), so the
			// key directory has no data and the provider may seal again.
			got, err := newTPMProvider(t, dir, seed).KEK()
			if err != nil {
				t.Fatalf("the next start did not recover: %v", err)
			}
			again, err := newTPMProvider(t, dir, seed).KEK()
			if err != nil || string(again) != string(got) {
				t.Fatalf("a later start does not unseal the recovered KEK: %v", err)
			}
			ents, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 1 || ents[0].Name() != "kek.tpm" {
				names := []string{}
				for _, e := range ents {
					names = append(names, e.Name())
				}
				t.Fatalf("key directory after recovery = %v, want [kek.tpm]", names)
			}
		})
	}
}

// TestTPMInit_ENOSPC_LeavesNoBlob: a full disk during the first seal fails as
// "blob-write-failed" with ENOSPC in the chain, returns no key, and leaves
// neither a blob nor a partial .pending file.
func TestTPMInit_ENOSPC_LeavesNoBlob(t *testing.T) {
	dir := t.TempDir()
	kek, err, died := runFirstSeal(t, dir, 62, blobFault{seam: "write", short: 5, err: syscall.ENOSPC})
	if died || err == nil || kek != nil {
		t.Fatalf("first seal on a full disk: died=%v key=%v err=%v", died, kek != nil, err)
	}
	if got := tpmClassOf(err); got != "blob-write-failed" {
		t.Fatalf("class = %q, want blob-write-failed; error: %v", got, err)
	}
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("ENOSPC is not in the chain: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a failed write left %d file(s), want none", len(ents))
	}
}
