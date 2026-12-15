// backup_v1_tail_test.go: archive-manipulation helpers (tar layout, gzip re-wrapping, directory
// snapshots) shared by restore_archive_regions_test.go. The v1 reader tests that once lived here were
// removed with the v1 reader (KFZ-2026-186); v2 drains the gzip stream in backupfmt.ExtractArchive.
package admin

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// tarSpan locates one tar entry inside an uncompressed tar stream.
type tarSpan struct {
	name   string
	header int // offset of the 512-byte header block
	body   int // offset of the first data byte
	size   int // data length
	pad    int // offset of the first padding byte
	padLen int // padding length (0 when size is a multiple of 512)
}

// tarLayout walks an uncompressed tar stream and returns every entry's span
// plus the offset of the end-of-archive marker (the first all-zero block).
func tarLayout(t *testing.T, tarBytes []byte) (spans []tarSpan, end int) {
	t.Helper()
	zero := make([]byte, 512)
	for off := 0; off+512 <= len(tarBytes); {
		blk := tarBytes[off : off+512]
		if bytes.Equal(blk, zero) {
			return spans, off
		}
		size, err := strconv.ParseInt(strings.Trim(string(blk[124:136]), "\x00 "), 8, 64)
		require.NoError(t, err, "fixture: tar size field at %d", off)
		s := tarSpan{
			name:   strings.TrimRight(string(blk[:100]), "\x00"),
			header: off,
			body:   off + 512,
			size:   int(size),
		}
		s.padLen = (512 - s.size%512) % 512
		s.pad = s.body + s.size
		spans = append(spans, s)
		off = s.pad + s.padLen
	}
	t.Fatal("fixture: no end-of-archive marker")
	return nil, 0
}

// gunzipAll returns the decompressed payload of a gzip file.
func gunzipAll(t *testing.T, gzBytes []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(gzBytes))
	require.NoError(t, err)
	out, err := io.ReadAll(gz)
	require.NoError(t, err)
	return out
}

// gzipOf compresses payload with a correct gzip trailer.
func gzipOf(t *testing.T, payload []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	_, err := gz.Write(payload)
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return out.Bytes()
}

// gzipWithTrailerOf compresses payload but writes the CRC-32 and length of
// trailerOf as the gzip trailer: what a bit flip in the plaintext looks like
// to a reader that checks the checksum recorded when the archive was written.
func gzipWithTrailerOf(t *testing.T, payload, trailerOf []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	out.Write([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	fw, err := flate.NewWriter(&out, flate.DefaultCompression)
	require.NoError(t, err)
	_, err = fw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, fw.Close())
	var trailer [8]byte
	binary.LittleEndian.PutUint32(trailer[:4], crc32.ChecksumIEEE(trailerOf))
	binary.LittleEndian.PutUint32(trailer[4:], uint32(len(trailerOf))) // #nosec G115 -- fixture is a few KiB
	out.Write(trailer[:])
	return out.Bytes()
}

// dirSnapshot lists every file under dir with its size, so a test can assert
// a refused restore left the target exactly as it was.
func dirSnapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	require.NoError(t, filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(d.Name(), ".server.lock") { // the lock file is created by every restore attempt, accepted or refused
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Name() == "dek.lock" && info.Size() == 0 { // the key lock file a refused restore keeps (KEY-RESTORE-TAILS-3 item 1)
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		out = append(out, fmt.Sprintf("%s %d", rel, info.Size()))
		return nil
	}))
	sort.Strings(out)
	return out
}

// restoreArchiveBytes writes archive into a fresh file and runs `admin
// restore` on it.
func restoreArchiveBytes(t *testing.T, archive []byte) (string, error) {
	t.Helper()
	restoreInput = filepath.Join(t.TempDir(), "backup.tar.gz")
	require.NoError(t, os.WriteFile(restoreInput, archive, 0600))
	return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
}
