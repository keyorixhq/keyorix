package admin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadBackupArchiveStructured turns FuzzReadBackupArchive (never panic, caps hold) into
// an accept/reject oracle. Restore reads an operator-supplied archive that may come from
// removable media, so each structural defect must refuse the archive and a sound archive
// must come back byte for byte. The fuzz bytes build a real v1 tar.gz: a database entry and
// one key entry of fuzzed length, then optional defects, one bit each:
//
//	bit0 first entry is not named MANIFEST.json    bit4 declared size is smaller than the body
//	bit1 an empty entry the manifest does not list bit5 gzip stream cut short
//	bit2 the listed key entry is a symlink         bit6 gzip trailer byte flipped
//	bit3 the database entry appears twice          bit7 the key entry the manifest lists is missing
//
// Expected, computed here and not from readBackupArchive: any defect is an error; with no
// defect the archive is accepted exactly when each entry fits maxEntry and the two fit
// maxTotal, and then returns the bytes that were written; an accepted archive never returns
// more than the caps in total.
const (
	structMaxEntry = 1024
	structMaxTotal = 2048
)

func buildStructuredArchive(spec []byte) (archive, db, key []byte, flags byte, manifestLen int) {
	at := func(i int) byte {
		if i < len(spec) {
			return spec[i]
		}
		return 0
	}
	db = bytes.Repeat([]byte{'d'}, int(at(0))*6)
	key = bytes.Repeat([]byte{'k'}, int(at(1))*6)
	flags = at(2)

	manifest := buildTestManifest(db, [][]byte{key})
	if flags&0x10 != 0 {
		if manifest.DBFile.Size > 0 {
			manifest.DBFile.Size-- // lie: the declared size is below the body
		} else {
			flags &^= 0x10 // an empty body cannot be under-declared
		}
	}
	mj, _ := json.Marshal(manifest)

	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gz)
	put := func(name string, typ byte, body []byte) {
		h := &tar.Header{Name: name, Typeflag: typ, Mode: 0o600, Size: int64(len(body))}
		if typ == tar.TypeSymlink {
			h.Linkname, h.Size, body = "/etc/passwd", 0, nil
		}
		_ = tw.WriteHeader(h)
		_, _ = tw.Write(body)
	}
	if flags&0x01 != 0 {
		put("NOT-MANIFEST.json", tar.TypeReg, mj) // a valid manifest under another name, first
	} else {
		put("MANIFEST.json", tar.TypeReg, mj)
	}
	put("db.sqlite", tar.TypeReg, db)
	if flags&0x80 == 0 {
		typ := byte(tar.TypeReg)
		if flags&0x04 != 0 {
			typ = tar.TypeSymlink // the listed key entry is a link, not a file
		}
		put("keyfiles/0", typ, key)
	}
	if flags&0x02 != 0 {
		put("unlisted.bin", tar.TypeReg, nil) // empty: a zero declared size would let it through a size cap
	}
	if flags&0x08 != 0 {
		put("db.sqlite", tar.TypeReg, db)
	}
	_ = tw.Close()
	_ = gz.Close()
	archive = raw.Bytes()
	if flags&0x20 != 0 && len(archive) > 12 {
		archive = archive[:len(archive)-12]
	}
	if flags&0x40 != 0 && len(archive) > 6 {
		archive = append([]byte(nil), archive...)
		archive[len(archive)-6] ^= 0xFF // CRC-32 / length trailer
	}
	return archive, db, key, flags, len(mj)
}

func FuzzReadBackupArchiveStructured(f *testing.F) {
	f.Add([]byte{10, 10, 0})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{171, 10, 0})  // database 1026 bytes: over the per-entry cap
	f.Add([]byte{170, 170, 0}) // 1020 + 1020 + manifest: over the 2048 total cap
	f.Add([]byte{160, 160, 0}) // 960 + 960 + manifest: fits
	for bit := 0; bit < 8; bit++ {
		f.Add([]byte{10, 10, 1 << bit})
	}
	f.Add([]byte{255, 255, 0})
	f.Fuzz(func(t *testing.T, spec []byte) {
		archive, db, key, flags, mlen := buildStructuredArchive(spec)
		path := filepath.Join(t.TempDir(), "a.tar.gz")
		if err := os.WriteFile(path, archive, 0o600); err != nil {
			t.Skip()
		}
		_, gotDB, gotKeys, err := readBackupArchive(path, structMaxEntry, structMaxTotal)

		fits := len(db) <= structMaxEntry && len(key) <= structMaxEntry && len(db)+len(key)+mlen <= structMaxTotal // MANIFEST.json counts toward the total
		if flags != 0 {
			if err == nil {
				t.Fatalf("ACCEPT: archive with defects %#02x was accepted (db=%d key=%d)", flags, len(db), len(key))
			}
			return
		}
		if !fits {
			if err == nil {
				t.Fatalf("ACCEPT: archive over the caps was accepted (db=%d key=%d)", len(db), len(key))
			}
			return
		}
		if err != nil {
			t.Fatalf("REJECT: sound archive within the caps was refused (db=%d key=%d): %v", len(db), len(key), err)
		}
		if !bytes.Equal(gotDB, db) || len(gotKeys) != 1 || !bytes.Equal(gotKeys[0], key) {
			t.Fatalf("ROUNDTRIP: bytes differ from what was archived (db %d vs %d, keys %d)", len(gotDB), len(db), len(gotKeys))
		}
		if int64(len(gotDB)) > structMaxEntry || int64(len(gotDB))+int64(len(gotKeys[0])) > structMaxTotal {
			t.Fatalf("CAP: accepted archive returned %d+%d bytes", len(gotDB), len(gotKeys[0]))
		}
	})
}
