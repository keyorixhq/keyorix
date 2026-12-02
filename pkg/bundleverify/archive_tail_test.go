package bundleverify

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// tarPadOffset returns the offset of the first padding byte of the last tar
// entry whose size is not a multiple of 512, in an uncompressed tar stream.
func tarPadOffset(t *testing.T, tarBytes []byte) int {
	t.Helper()
	pad := -1
	for off := 0; off+512 <= len(tarBytes); {
		blk := tarBytes[off : off+512]
		if bytes.Equal(blk, make([]byte, 512)) {
			break
		}
		size, err := strconv.ParseInt(strings.Trim(string(blk[124:136]), "\x00 "), 8, 64)
		if err != nil {
			t.Fatalf("fixture: tar size field at %d: %v", off, err)
		}
		body := off + 512
		padLen := (512 - int(size)%512) % 512
		if padLen > 0 {
			pad = body + int(size)
		}
		off = body + int(size) + padLen
	}
	if pad < 0 {
		t.Fatal("fixture: no tar entry has padding")
	}
	return pad
}

func gunzipBundle(t *testing.T, gzBytes []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func gzipBundle(t *testing.T, payload []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	if _, err := gz.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// gzipWithTrailerOf compresses payload but writes the CRC-32 and length of
// trailerOf as the gzip trailer: what a bit flip in the plaintext looks like to
// a reader that checks the checksum recorded when the bundle was written.
func gzipWithTrailerOf(t *testing.T, payload, trailerOf []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	out.Write([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	fw, err := flate.NewWriter(&out, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	var trailer [8]byte
	binary.LittleEndian.PutUint32(trailer[:4], crc32.ChecksumIEEE(trailerOf))
	binary.LittleEndian.PutUint32(trailer[4:], uint32(len(trailerOf))) // #nosec G115 -- fixture is a few KiB
	out.Write(trailer[:])
	return out.Bytes()
}

// TestVerify_RefusesDamagedArchiveTail: the tar reader never reads entry padding
// or anything after the end-of-archive marker, so every component digest and the
// manifest signature stay valid when a byte is flipped there. The gzip stream
// must be read to EOF so its CRC-32 and length are checked, and trailing bytes
// after it refused. Both Verify (airgap import check) and Extract go through the
// same pass; for Extract the installed-version marker, the state the next
// import's no-downgrade gate trusts, must not advance.
func TestVerify_RefusesDamagedArchiveTail(t *testing.T) {
	// 100-byte components are not a multiple of the 512-byte tar block, so each
	// is followed by padding the tar reader skips without reading.
	files := map[string]string{
		"bin/keyorix":  strings.Repeat("a", 100),
		"images/a.tar": strings.Repeat("b", 100),
	}
	bundle, reg, _ := signedBundle(t, files, "1.2.0", "release-1", "")
	tarBytes := gunzipBundle(t, bundle)
	padOffset := tarPadOffset(t, tarBytes)
	if tarBytes[padOffset] != 0 {
		t.Fatalf("fixture: padding byte at %d is not zero", padOffset)
	}

	flippedPadding := bytes.Clone(tarBytes)
	flippedPadding[padOffset] ^= 0x01
	flippedTrailer := gzipBundle(t, tarBytes)
	flippedTrailer[len(flippedTrailer)-8] ^= 0x01 // CRC-32 field

	cases := []struct {
		name   string
		bundle []byte
	}{
		{"flipped byte in gzip CRC trailer", flippedTrailer},
		{"flipped byte in tar entry padding", gzipWithTrailerOf(t, flippedPadding, tarBytes)},
		{"garbage after the gzip stream", append(gzipBundle(t, tarBytes), []byte("not a gzip member")...)},
		{"truncated gzip trailer", gzipBundle(t, tarBytes)[:len(gzipBundle(t, tarBytes))-4]},
		{"more than 1 MiB after the tar end", gzipBundle(t, append(bytes.Clone(tarBytes), make([]byte, 1<<20+4096)...))},
	}

	t.Run("untouched bundle, recompressed, verifies (control)", func(t *testing.T) {
		if _, err := Verify(bytes.NewReader(gzipBundle(t, tarBytes)), reg); err != nil {
			t.Fatalf("control must verify: %v", err)
		}
	})

	for _, tc := range cases {
		t.Run("Verify/"+tc.name, func(t *testing.T) {
			if _, err := Verify(bytes.NewReader(tc.bundle), reg); err == nil {
				t.Fatal("Verify accepted a bundle with a damaged archive tail")
			}
		})
		t.Run("Extract/"+tc.name, func(t *testing.T) {
			dest := t.TempDir()
			if _, err := Extract(bytes.NewReader(tc.bundle), reg, dest, ""); err == nil {
				t.Fatal("Extract accepted a bundle with a damaged archive tail")
			}
			// Components are staged as they verify (each one digest-checked), so dest may hold
			// them, but the marker the next import's no-downgrade gate trusts must not exist.
			if _, err := os.Stat(filepath.Join(dest, installedVersionMarker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("installed-version marker written after a refused bundle (stat err=%v)", err)
			}
		})
	}
}
