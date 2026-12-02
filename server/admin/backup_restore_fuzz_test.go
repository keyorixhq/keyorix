package admin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

const (
	fuzzV1MaxEntry int64 = 64 << 10
	fuzzV1MaxTotal int64 = 256 << 10
)

// v1FuzzEntry is one tar entry of a crafted v1 archive.
type v1FuzzEntry struct {
	name string
	typ  byte
	body []byte
}

// craftV1Archive writes a gzip+tar archive from raw entries (the caller supplies
// MANIFEST.json itself, so a wrong first entry, a duplicate or a non-regular one
// can be expressed) and appends `trailing` zero bytes after the tar end marker.
func craftV1Archive(tb testing.TB, entries []v1FuzzEntry, trailing int) []byte {
	tb.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o600, Typeflag: e.typ}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		} else {
			h.Linkname = "target"
		}
		if err := tw.WriteHeader(h); err != nil {
			tb.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				tb.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	if trailing > 0 {
		if _, err := gz.Write(make([]byte, trailing)); err != nil {
			tb.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func v1ManifestJSON(tb testing.TB, m backupManifest) []byte {
	tb.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// referenceV1Accepts is an independent statement of when readBackupArchive may
// succeed: gzip+tar parse, MANIFEST.json first, regular files only, unique names,
// every other entry listed in the manifest with a body no longer than its declared
// size (itself within the per-entry cap), bodies within the total cap, the whole
// gzip stream intact and no more than the total cap past the end marker, the
// database entry present and every key file present.
func referenceV1Accepts(data []byte, maxEntry, maxTotal int64) bool {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	tr := tar.NewReader(gz)
	var m backupManifest
	var total int64
	seen := map[string]bool{}
	haveDB := false
	keys := map[string]bool{}
	first := true
	body := func(limit int64) ([]byte, bool) {
		eff := min(max(maxTotal-total, 0), limit)
		b, err := io.ReadAll(io.LimitReader(tr, eff+1))
		if err != nil || int64(len(b)) > eff {
			return nil, false
		}
		total += int64(len(b))
		return b, true
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || seen[h.Name] {
			return false
		}
		seen[h.Name] = true
		if first {
			first = false
			if h.Name != "MANIFEST.json" {
				return false
			}
			b, ok := body(maxEntry)
			if !ok || json.Unmarshal(b, &m) != nil {
				return false
			}
			continue
		}
		var size int64
		switch {
		case h.Name == m.DBFile.TarName:
			size = m.DBFile.Size
		default:
			found := false
			for _, kf := range m.KeyFiles {
				if kf.TarName == h.Name {
					size, found = kf.Size, true
					break
				}
			}
			if !found {
				return false
			}
		}
		if size < 0 || size > maxEntry {
			return false
		}
		if _, ok := body(size); !ok {
			return false
		}
		if h.Name == m.DBFile.TarName {
			haveDB = true
		} else {
			keys[h.Name] = true
		}
	}
	if first {
		return false
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(gz, maxTotal+1)); err != nil || n > maxTotal {
		return false
	}
	if !haveDB {
		return false
	}
	for _, kf := range m.KeyFiles {
		if !keys[kf.TarName] {
			return false
		}
	}
	return true
}

// FuzzReadBackupArchive is the #2099 review's item 6 fuzz target: restore
// reads an operator-supplied archive that may come from untrusted or
// removable media, so readBackupArchive must never panic on malformed input,
// and must never allocate more than the caps it's given regardless of what
// the input claims to decompress to. The caps passed here are deliberately
// tiny -- this exercises "bounded allocation" directly (a cap that were
// silently bypassed would show up as this fuzz run stalling/OOMing, not
// merely as a wrong error), not just an inference from reading the code.
func FuzzReadBackupArchive(f *testing.F) {
	valid := fuzzSeedValidArchive(f)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("not a gzip archive at all"))
	f.Add([]byte{0x1f, 0x8b}) // gzip magic bytes, nothing else
	for _, seed := range v1FuzzSeeds(f) {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "fuzz-archive.tar.gz")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Skip()
		}
		_, db, keys, err := readBackupArchive(path, fuzzV1MaxEntry, fuzzV1MaxTotal)
		want := referenceV1Accepts(data, fuzzV1MaxEntry, fuzzV1MaxTotal)
		if (err == nil) != want {
			t.Fatalf("v1 archive verdict: readBackupArchive err=%v, independent reference accepts=%v (%d bytes)", err, want, len(data))
		}
		if err == nil {
			total := int64(len(db))
			for _, k := range keys {
				total += int64(len(k))
			}
			if int64(len(db)) > fuzzV1MaxEntry || total > fuzzV1MaxTotal {
				t.Fatalf("returned %d db bytes / %d total, over the %d/%d caps", len(db), total, fuzzV1MaxEntry, fuzzV1MaxTotal)
			}
		}
	})
}

// v1FuzzSeeds are archives that each break exactly one rule (and valid ones), so the
// seed corpus alone exercises every refusal and every accept branch.
func v1FuzzSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	db := []byte("db-bytes")
	key := []byte("key-bytes")
	good := buildTestManifest(db, [][]byte{key})
	mj := v1ManifestJSON(tb, good)
	man := v1FuzzEntry{"MANIFEST.json", tar.TypeReg, mj}
	dbE := v1FuzzEntry{good.DBFile.TarName, tar.TypeReg, db}
	keyE := v1FuzzEntry{good.KeyFiles[0].TarName, tar.TypeReg, key}
	withSize := func(dbSize int64, keySize int64) []byte {
		m := good
		m.DBFile.Size = dbSize
		m.KeyFiles = []backupFileEntry{good.KeyFiles[0]}
		m.KeyFiles[0].Size = keySize
		return v1ManifestJSON(tb, m)
	}
	bigDB := bytes.Repeat([]byte("D"), int(fuzzV1MaxEntry)+1)
	mid := bytes.Repeat([]byte("K"), int(fuzzV1MaxEntry))
	return [][]byte{
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE}, 0),
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE}, 16),                                                                        // zero bytes after the end marker
		craftV1Archive(tb, []v1FuzzEntry{{"not-the-manifest", tar.TypeReg, mj}, dbE, keyE}, 0),                                       // a valid manifest under the wrong first name
		craftV1Archive(tb, []v1FuzzEntry{dbE, man, keyE}, 0),                                                                         // first entry is not the manifest
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, dbE, keyE}, 0),                                                                    // duplicate entry
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, {good.KeyFiles[0].TarName, tar.TypeSymlink, nil}}, 0),                             // non-regular entry
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE, {"extra", tar.TypeReg, []byte("x")}}, 0),                                    // unlisted entry
		craftV1Archive(tb, []v1FuzzEntry{man, dbE}, 0),                                                                               // listed key file missing
		craftV1Archive(tb, []v1FuzzEntry{man, keyE}, 0),                                                                              // database entry missing
		craftV1Archive(tb, []v1FuzzEntry{man}, 0),                                                                                    // nothing but the manifest
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, withSize(int64(len(db))-1, int64(len(key)))}, dbE, keyE}, 0), // body longer than declared
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, withSize(fuzzV1MaxEntry+1, int64(len(key)))}, {good.DBFile.TarName, tar.TypeReg, bigDB}, keyE}, 0),                                    // declared over the per-entry cap
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, withSize(-1, int64(len(key)))}, dbE, keyE}, 0),                                                                                        // negative declared size
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, withSize(fuzzV1MaxEntry, fuzzV1MaxEntry)}, {good.DBFile.TarName, tar.TypeReg, mid}, {good.KeyFiles[0].TarName, tar.TypeReg, mid}}, 0), // exactly at the per-entry cap
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, append(append([]byte{}, mj...), bytes.Repeat([]byte(" "), int(fuzzV1MaxEntry)+1-len(mj))...)}, dbE, keyE}, 0),                         // valid manifest, one byte over the cap
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE, {"extra", tar.TypeReg, nil}}, 0),                                                                                                                     // unlisted entry with an empty body
		craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE}, int(fuzzV1MaxTotal)+4096),                                                                                                                           // more than the total cap after the end marker
		corruptGzipTrailer(craftV1Archive(tb, []v1FuzzEntry{man, dbE, keyE}, 0)),                                                                                                                              // CRC damaged
		totalOverCapArchive(tb),
		craftV1Archive(tb, []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, []byte("{not json")}, dbE, keyE}, 0),
	}
}

func fuzzSeedValidArchive(f *testing.F) []byte {
	f.Helper()
	dbData := []byte("seed-db-bytes")
	keyData := [][]byte{[]byte("seed-key-bytes")}
	manifest := buildTestManifest(dbData, keyData)

	path := filepath.Join(f.TempDir(), "seed-valid.tar.gz")
	if err := writeBackupArchive(path, manifest, dbData, keyData); err != nil {
		f.Fatalf("build seed archive: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		f.Fatalf("read seed archive: %v", err)
	}
	return data
}

// corruptGzipTrailer flips a byte of the gzip CRC-32 so every tar entry still parses.
func corruptGzipTrailer(b []byte) []byte {
	out := append([]byte(nil), b...)
	out[len(out)-8] ^= 0xff
	return out
}

// totalOverCapArchive declares a database and four key files of exactly the per-entry cap
// each: every entry passes its own cap, the sum passes the total cap.
func totalOverCapArchive(tb testing.TB) []byte {
	tb.Helper()
	body := bytes.Repeat([]byte("Z"), int(fuzzV1MaxEntry))
	m := backupManifest{DBFile: backupFileEntry{TarName: "db.sqlite", Size: int64(len(body))}}
	entries := []v1FuzzEntry{{"MANIFEST.json", tar.TypeReg, nil}, {"db.sqlite", tar.TypeReg, body}}
	for _, n := range []string{"k0", "k1", "k2", "k3"} {
		m.KeyFiles = append(m.KeyFiles, backupFileEntry{TarName: n, Size: int64(len(body))})
		entries = append(entries, v1FuzzEntry{n, tar.TypeReg, body})
	}
	entries[0].body = v1ManifestJSON(tb, m)
	return craftV1Archive(tb, entries, 0)
}
