// backup_v1_tail_test.go: `admin restore` must refuse a v1 archive whose gzip
// trailer or tar entry padding is damaged. The tar reader never reads entry
// padding or anything after the end-of-archive marker, so unless the gzip
// stream is drained to EOF (which makes compress/gzip verify its CRC-32 and
// length over everything it inflated) such a byte flip is accepted: every
// entry's own SHA-256 still matches. v2 already drains
// (backupfmt.ExtractArchive); this file pins the same for the v1 reader.
//
// Not t.Parallel(): drives runAdminRestore, which mutates package-level flags.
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

	"github.com/keyorixhq/keyorix/internal/i18n"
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
		rel, _ := filepath.Rel(dir, p)
		out = append(out, fmt.Sprintf("%s %d", rel, info.Size()))
		return nil
	}))
	sort.Strings(out)
	return out
}

const v1FixturePassphrase = "v095-fixture-passphrase-1234"

// v1FixturePath is absolute and fixed at package init: tests chdir into their
// restore target, which would break a relative "testdata/..." lookup.
var v1FixturePath = func() string {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(wd, "testdata", "v0.95.0-backup.tar.gz")
}()

// v1RestoreTarget prepares an empty restore target whose config matches the
// real v0.95.0 archive's recorded key-file paths (see
// TestBackupRestore_PropertyRoundTrip_V1ArchiveOnHEAD) and returns the target
// directory plus the fixture archive's bytes.
func v1RestoreTarget(t *testing.T) (dstDir string, fixture []byte) {
	t.Helper()
	resetBackupRestoreFlags(t)
	restoreAcceptUnsignedV1 = true // the real v0.95.0 archive is an unsigned v1 fixture
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", v1FixturePassphrase)

	fixture, err := os.ReadFile(v1FixturePath)
	require.NoError(t, err)

	dstDir = t.TempDir()
	chdirTest(t, dstDir)
	cfgPath := filepath.Join(dstDir, "keyorix.yaml")
	require.NoError(t, os.WriteFile(cfgPath, fmt.Appendf(nil, `storage:
  type: local
  database:
    path: %s
  encryption:
    enabled: true
    dek_path: keys/dek.key
    salt_path: keys/kek.salt
`, filepath.Join(dstDir, "secrets.db")), 0600))
	configPathFlag = cfgPath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0
	return dstDir, fixture
}

// restoreArchiveBytes writes archive into a fresh file and runs `admin
// restore` on it.
func restoreArchiveBytes(t *testing.T, archive []byte) (string, error) {
	t.Helper()
	restoreInput = filepath.Join(t.TempDir(), "backup.tar.gz")
	require.NoError(t, os.WriteFile(restoreInput, archive, 0600))
	return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
}

// TestAdminRestore_V1RefusesDamagedGzipTail: a v1 archive with one byte
// flipped in the gzip trailer or in tar entry padding (every entry checksum
// still matches) must be refused as corrupted, leaving the target untouched.
func TestAdminRestore_V1RefusesDamagedGzipTail(t *testing.T) {
	_, fixture := v1RestoreTarget(t)
	tarBytes := gunzipAll(t, fixture)
	spans, _ := tarLayout(t, tarBytes)

	padOffset := -1
	for _, s := range spans {
		if s.padLen > 0 {
			padOffset = s.pad // last entry with padding wins
		}
	}
	require.GreaterOrEqual(t, padOffset, 0, "fixture: no entry has tar padding")
	require.Zero(t, tarBytes[padOffset], "fixture: padding byte must be zero")

	cases := []struct {
		name    string
		archive func() []byte
	}{
		{"flipped byte in gzip CRC trailer", func() []byte {
			gz := gzipOf(t, tarBytes)
			gz[len(gz)-8] ^= 0x01
			return gz
		}},
		{"flipped byte in tar entry padding", func() []byte {
			flipped := bytes.Clone(tarBytes)
			flipped[padOffset] ^= 0x01
			return gzipWithTrailerOf(t, flipped, tarBytes)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dstDir, _ := v1RestoreTarget(t) // a fresh target per case: a wrongly accepted archive must not poison the next
			before := dirSnapshot(t, dstDir)
			out, err := restoreArchiveBytes(t, tc.archive())
			require.Error(t, err, "output was:\n%s", out)
			require.Contains(t, err.Error(), "corrupted or has been tampered with")
			require.Equal(t, before, dirSnapshot(t, dstDir), "a refused restore must leave the target untouched")
		})
	}
}

// TestAdminRestore_V1ReGzippedFixtureRestores is the green control for the
// test above: the same fixture, decompressed and recompressed with a correct
// trailer, still restores, so the refusals there come from the damage and not
// from the recompression.
func TestAdminRestore_V1ReGzippedFixtureRestores(t *testing.T) {
	_, fixture := v1RestoreTarget(t)
	out, err := restoreArchiveBytes(t, gzipOf(t, gunzipAll(t, fixture)))
	require.NoError(t, err, "output was:\n%s", out)
	require.Contains(t, out, "verify-audit on the restored database: VALID")
}
