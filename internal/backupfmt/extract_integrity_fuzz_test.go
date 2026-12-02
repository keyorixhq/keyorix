package backupfmt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// FuzzExtractArchiveIntegrity checks the two integrity gates of ExtractArchive
// against an independent construction of the archive: an entry whose bytes do
// not hash to the manifest's sha256 is refused, and damage to the gzip trailer
// (CRC-32 / length, which tar never reads) is refused. A clean archive built the
// same way is accepted, so the refusals cannot be an artifact of a broken
// builder. It does NOT cover path safety or caps (FuzzExtractArchivePathSafety,
// FuzzExtractArchive).
func FuzzExtractArchiveIntegrity(f *testing.F) {
	f.Add([]byte("key-bytes"), byte(0), uint16(0))
	f.Add([]byte("key-bytes"), byte(1), uint16(0))
	f.Add([]byte("key-bytes"), byte(2), uint16(3))
	f.Add([]byte("key-bytes"), byte(2), uint16(7))
	f.Add([]byte{0}, byte(1), uint16(5))

	f.Fuzz(func(t *testing.T, payload []byte, mode byte, pos uint16) {
		if len(payload) == 0 || len(payload) > 1<<10 {
			t.Skip()
		}
		sum := sha256.Sum256(payload)
		sha := hex.EncodeToString(sum[:])
		mode %= 3
		if mode == 1 {
			// A different but well-formed digest.
			b := []byte(sha)
			if b[int(pos)%len(b)] == 'a' {
				b[int(pos)%len(b)] = 'b'
			} else {
				b[int(pos)%len(b)] = 'a'
			}
			sha = string(b)
		}
		m := Manifest{KeyFiles: []KeyFileEntry{{OriginalPath: "k", TarName: "keyfiles/k0", Size: int64(len(payload)), SHA256: sha}}}
		mj, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, e := range []struct {
			name string
			data []byte
		}{{"MANIFEST.json", mj}, {"keyfiles/k0", payload}} {
			if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if mode == 2 {
			// The last 8 bytes are the gzip CRC-32 and ISIZE: any flip there is damage.
			data[len(data)-8+int(pos)%8] ^= 1 << (pos / 8 % 8)
		}
		_, err = ExtractArchive(bytes.NewReader(data), t.TempDir(), 1<<12, 1<<14)
		switch mode {
		case 0:
			if err != nil {
				t.Fatalf("a clean archive was refused: %v", err)
			}
		case 1:
			// Only the checksum gate may refuse it: any other refusal would hide a
			// disabled gate behind an unrelated earlier check.
			if err == nil || !strings.Contains(err.Error(), "(checksum mismatch)") {
				t.Fatalf("an entry whose sha256 differs from the manifest was not refused by the checksum gate: %v", err)
			}
		case 2:
			// compress/gzip reports both a CRC-32 and an ISIZE mismatch as ErrChecksum.
			if !errors.Is(err, gzip.ErrChecksum) {
				t.Fatalf("an archive with a damaged gzip trailer was not refused by the gzip checksum gate (flip at trailer byte %d): %v", int(pos)%8, err)
			}
		}
	})
}
