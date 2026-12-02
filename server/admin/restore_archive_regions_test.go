// restore_archive_regions_test.go: deterministic, in-process form of the
// scripts/airgap-e2e.sh tamper leg ("admin restore accepted a tampered
// archive", flaky). The script flips a byte somewhere in a real archive and
// expects `admin restore` to refuse it; which region the byte landed in decided
// whether the old readers noticed. This test flips one byte in EACH region of a
// real archive, in both archive formats, and requires a refusal for every one,
// with the restore target left untouched.
//
// Regions: tar header, entry body (the entry's own SHA-256 catches it), tar
// entry padding, the end-of-archive marker, the gzip CRC-32 and length trailer,
// a truncated trailer, and bytes appended after the gzip stream. Padding, end
// marker and gzip-trailer flips are made the way bit rot makes them: the
// stored CRC-32 no longer matches the data. Not t.Parallel(): drives
// runAdminRestore, which mutates package-level flags.
package admin

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// regionFormat is one archive format under test: its real archive and a way to
// get a fresh, empty restore target for it.
type regionFormat struct {
	name      string
	archive   []byte
	newTarget func(t *testing.T) (dstDir string)
}

// v1RegionFormat is the real v0.95.0 release archive.
func v1RegionFormat(t *testing.T) regionFormat {
	t.Helper()
	_, fixture := v1RestoreTarget(t) // sets the passphrase env for this test too
	return regionFormat{
		name:    "v1",
		archive: fixture,
		newTarget: func(t *testing.T) string {
			dst, _ := v1RestoreTarget(t)
			return dst
		},
	}
}

// v2RegionFormat is a real archive written by `admin backup` of an encrypted
// local/sqlite deployment.
func v2RegionFormat(t *testing.T) regionFormat {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	require.NoError(t, encryption.NewService(encCfg, srcDir).Initialize("test-passphrase-1234"))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)

	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "backup output:\n%s", out)

	archive, err := os.ReadFile(archivePath) // #nosec G304 -- this test's own backup output
	require.NoError(t, err)
	return regionFormat{
		name:    "v2",
		archive: archive,
		newTarget: func(t *testing.T) string {
			resetBackupRestoreFlags(t)
			dst := t.TempDir()
			chdirTest(t, dst)
			configPathFlag = writeBackupRestoreTestConfig(t, dst, filepath.Join(dst, "secrets.db"))
			restoreOverwriteExisting = false
			restoreMaxEntryBytes = 0
			restoreMaxTotalBytes = 0
			return dst
		},
	}
}

func TestAdminRestore_RefusesTamperInEveryArchiveRegion(t *testing.T) {
	formats := []struct {
		name string
		mk   func(*testing.T) regionFormat
	}{
		{"v1", v1RegionFormat},
		{"v2", v2RegionFormat},
	}
	for _, format := range formats {
		t.Run(format.name, func(t *testing.T) {
			f := format.mk(t)
			tarBytes := gunzipAll(t, f.archive)
			spans, end := tarLayout(t, tarBytes)
			require.GreaterOrEqual(t, len(spans), 2, "fixture: want MANIFEST.json plus at least one entry")

			// last is the last non-empty entry other than MANIFEST.json: a table
			// or key file whose own SHA-256 the reader checks.
			var last tarSpan
			padOffset := -1
			for _, s := range spans {
				if s.padLen > 0 {
					padOffset = s.pad
				}
				if s.name != "MANIFEST.json" && s.size > 0 {
					last = s
				}
			}
			require.GreaterOrEqual(t, padOffset, 0, "fixture: no entry has tar padding")
			require.NotEmpty(t, last.name, "fixture: no non-empty entry besides MANIFEST.json")

			// flip returns tarBytes with one byte changed at off.
			flip := func(off int) []byte {
				b := bytes.Clone(tarBytes)
				b[off] ^= 0x01
				return b
			}
			cleanGz := func() []byte { return gzipOf(t, tarBytes) }

			regions := []struct {
				name    string
				archive func() []byte
			}{
				{"tar header of the last entry", func() []byte { return gzipOf(t, flip(last.header+100)) }},
				{"body of the last entry", func() []byte { return gzipOf(t, flip(last.body)) }},
				{"tar entry padding", func() []byte { return gzipWithTrailerOf(t, flip(padOffset), tarBytes) }},
				{"tar end-of-archive marker", func() []byte { return gzipWithTrailerOf(t, flip(end+7), tarBytes) }},
				{"gzip CRC-32 trailer", func() []byte {
					gz := cleanGz()
					gz[len(gz)-8] ^= 0x01
					return gz
				}},
				{"gzip length trailer", func() []byte {
					gz := cleanGz()
					gz[len(gz)-1] ^= 0x01
					return gz
				}},
				{"truncated gzip trailer", func() []byte {
					gz := cleanGz()
					return gz[:len(gz)-4]
				}},
				{"trailing garbage after the gzip stream", func() []byte {
					return append(cleanGz(), bytes.Repeat([]byte{0xA5}, 64)...)
				}},
				{"trailing zero bytes after the gzip stream", func() []byte {
					return append(cleanGz(), make([]byte, 512)...)
				}},
				{"data after the tar end-of-archive marker", func() []byte {
					junk := binary.BigEndian.AppendUint64(nil, 0xDEADBEEFCAFEF00D)
					return gzipWithTrailerOf(t, append(bytes.Clone(tarBytes), junk...), tarBytes)
				}},
			}

			t.Run("untouched archive, recompressed, restores (control)", func(t *testing.T) {
				f.newTarget(t)
				out, err := restoreArchiveBytes(t, cleanGz())
				require.NoError(t, err, "output was:\n%s", out)
				require.Contains(t, out, "verify-audit on the restored database: VALID")
			})

			for _, r := range regions {
				t.Run(r.name, func(t *testing.T) {
					dstDir := f.newTarget(t) // a fresh target per region: a wrongly accepted archive must not poison the next
					before := dirSnapshot(t, dstDir)
					out, err := restoreArchiveBytes(t, r.archive())
					require.Error(t, err, "restore accepted a tampered archive; output was:\n%s", out)
					require.Equal(t, before, dirSnapshot(t, dstDir), "a refused restore must leave the target untouched")
				})
			}
		})
	}
}
