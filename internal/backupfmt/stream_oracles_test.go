package backupfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/streamcheck"
)

// extractParser extracts into a fresh staging dir and fingerprints the manifest
// and every staged file.
func extractParser(t testing.TB) streamcheck.Parser {
	return func(r io.Reader) (string, error) {
		dir := t.TempDir()
		m, err := ExtractArchive(r, dir, 1<<20, 4<<20)
		if err != nil {
			return "", err
		}
		h := sha256.New()
		mj, _ := json.Marshal(m)
		h.Write(mj)
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return werr
			}
			b, rerr := os.ReadFile(p)
			rel, _ := filepath.Rel(dir, p)
			h.Write([]byte(rel))
			h.Write(b)
			return rerr
		})
		return hex.EncodeToString(h.Sum(nil)), err
	}
}

func realArchive(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := writeBackupModels(openTestDB(t), testSeedModels(), 1, "", testManifestKey(), nil, nil, &buf); err != nil {
		t.Fatalf("build archive: %v", err)
	}
	return buf.Bytes()
}

// Stream oracles on the backup reader: the verdict must not depend on how the
// bytes are chunked, and a read error must never read as a restorable archive.
func TestExtractArchive_StreamOracles(t *testing.T) {
	raw := realArchive(t)
	flipped := bytes.Clone(raw)
	flipped[len(flipped)-3] ^= 0x01 // gzip trailer
	for name, data := range map[string][]byte{
		"valid":     raw,
		"bad crc":   flipped,
		"truncated": raw[:len(raw)/2],
		"empty":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			o := streamcheck.Options{Strict: true}
			streamcheck.CheckChunkInvariance(t, "backupfmt.ExtractArchive", data, extractParser(t), o)
			streamcheck.CheckMidStreamError(t, "backupfmt.ExtractArchive", data, extractParser(t), o)
		})
	}
}

// The backup writer must report a writer that fails or accepts too few bytes.
func TestWriteBackup_StreamOracles(t *testing.T) {
	db := openTestDB(t)
	streamcheck.CheckShortWrite(t, "backupfmt.WriteBackup", func(w io.Writer) error {
		_, err := writeBackupModels(db, testSeedModels(), 1, "", testManifestKey(), nil, nil, w)
		return err
	}, streamcheck.Options{})
}
