package admin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// unattendedRun is one `admin recovery-key rotate` without the ceremony.
type unattendedRun struct {
	out, errOut, stdout string // the command's output, its stderr, and what went to the process stdout
	err                 error
	generated           int // how many keys were generated
}

// rotateUnattended runs rotate with stdin a terminal or not and the given
// output writer (nil: a buffer, which is not a terminal), after set() put the
// flags in place. key is what the run generates, if it gets that far.
func rotateUnattended(t *testing.T, stdinTTY bool, out io.Writer, set func()) (key []byte, r unattendedRun) {
	t.Helper()
	key, _ = pinCeremonyKey(t)
	pinned := generateRecoveryKeySymbols
	generateRecoveryKeySymbols = func() ([]byte, error) { r.generated++; return pinned() }
	stdinIsTerminal = func() bool { return stdinTTY }
	if set != nil {
		set()
	}
	var buf, errBuf bytes.Buffer
	if out == nil {
		out = &buf
	}
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(out)
	cmd.SetErr(&errBuf)
	r.stdout, _ = captureStdout(t, func() error { r.err = runRotateRecoveryKey(cmd, nil); return nil })
	if b, ok := out.(interface{ String() string }); ok {
		r.out = b.String()
	}
	r.errOut = errBuf.String()
	return key, r
}

var keyNoise = regexp.MustCompile(`[-\s]`)

// requireKeyNowhere asserts key appears in none of the texts, dashed, split
// over lines or bare.
func requireKeyNowhere(t *testing.T, key []byte, texts ...string) {
	t.Helper()
	for i, s := range texts {
		assert.NotContains(t, strings.ToUpper(keyNoise.ReplaceAllString(s, "")), string(key), "text %d carries the recovery key", i)
	}
}

func (r unattendedRun) texts() []string {
	s := []string{r.out, r.errOut, r.stdout}
	if r.err != nil {
		s = append(s, r.err.Error())
	}
	return s
}

// keyFromSheet reads the key back from a recovery sheet.
func keyFromSheet(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- test file
	require.NoError(t, err)
	m := regexp.MustCompile(`Recovery key:\n\s+(\S+)\n\s+(\S+)\n`).FindSubmatch(body)
	require.NotNil(t, m, "no key in the sheet")
	return string(m[1]) + string(m[2])
}

// Without a terminal on both ends and without a destination, rotate refuses
// before a key is generated. Red on main: the verifier was stored and the key
// printed to the pipe.
func TestRotateUnattended_NoDestination_Refused(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stdinTTY bool
		out      io.Writer
	}{
		{"stdin and stdout not terminals", false, nil},
		{"stdin a terminal, stdout a pipe", true, nil},
		{"stdin not a terminal, stdout a terminal", false, &fakeTerminalOut{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			key, r := rotateUnattended(t, tc.stdinTTY, tc.out, nil)
			require.Error(t, r.err)
			assert.Equal(t, 1, exitCodeOf(r.err))
			assert.Equal(t, "recovery-key rotate: no terminal, so the key would land in a log or a pipe. "+
				"Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) "+
				"or --recipient <age1pq1...>.", r.err.Error())
			assert.Zero(t, r.generated, "a key was generated for a refused run")
			assert.Empty(t, r.out)
			requireKeyNowhere(t, key, r.texts()...)
			env.requireUnchanged(t)
		})
	}
}

func TestRotateUnattended_ConflictingFlags_Refused(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	for _, tc := range []struct {
		name                    string
		file, recipient, output bool
		want                    string
	}{
		{"file and recipient", true, true, false, "Use one of them."},
		{"file, recipient and output", true, true, true, "Use one of them."},
		{"file and output", true, false, true, "Use one of them."},
		{"output without recipient", false, false, true, "--output requires --recipient"},
	} {
		for _, tty := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				env := newCeremonyEnv(t)
				sheet, output := sheetPath(t), filepath.Join(t.TempDir(), "key.age")
				var out io.Writer
				if tty {
					out = &fakeTerminalOut{}
				}
				_, r := rotateUnattended(t, tty, out, func() {
					if tc.file {
						rotateRecoveryKeyFile = sheet
					}
					if tc.recipient {
						rotateRecoveryKeyRecipient = id.Recipient().String()
					}
					if tc.output {
						rotateRecoveryKeyOutput = output
					}
				})
				require.Error(t, r.err)
				assert.Contains(t, r.err.Error(), tc.want)
				if !tc.file {
					assert.Contains(t, r.err.Error(), "--recovery-key-file <path>", "the refusal must name the plaintext form")
				}
				assert.Zero(t, r.generated)
				requireGone(t, sheet)
				requireGone(t, output)
				env.requireUnchanged(t)
			})
		}
	}
}

// Every way --recovery-key-file can fail leaves the stored key as it was and
// no file behind, and puts the key in no output and no error.
func TestRotateUnattended_RecoveryKeyFile_FailureStoresNothing(t *testing.T) {
	cases := []struct {
		name    string
		path    func(t *testing.T, env *ceremonyEnv, dir string) string // default: dir/sheet.txt
		setup   func(t *testing.T, path string)
		wantErr string
		kept    string // what must still be at the path afterwards ("" = nothing)
	}{
		{name: "existing file", wantErr: "already exists", kept: "keep me", setup: func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte("keep me"), 0o600))
		}},
		{name: "symlink to a file", wantErr: "already exists", kept: "link", setup: func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "target")
			require.NoError(t, os.WriteFile(target, []byte("untouched"), 0o600))
			require.NoError(t, os.Symlink(target, path))
			t.Cleanup(func() {
				body, err := os.ReadFile(target) // #nosec G304 -- test file
				require.NoError(t, err)
				assert.Equal(t, "untouched", string(body), "the key was written through the symlink")
			})
		}},
		{name: "dangling symlink", wantErr: "already exists", kept: "link", setup: func(t *testing.T, path string) {
			require.NoError(t, os.Symlink(filepath.Join(filepath.Dir(path), "elsewhere"), path))
			t.Cleanup(func() { requireGone(t, filepath.Join(filepath.Dir(path), "elsewhere")) })
		}},
		{name: "FIFO", wantErr: "already exists", kept: "fifo", setup: func(t *testing.T, path string) {
			require.NoError(t, syscall.Mkfifo(path, 0o600))
		}},
		{name: "missing directory", wantErr: "no such file", path: func(_ *testing.T, _ *ceremonyEnv, dir string) string {
			return filepath.Join(dir, "absent", "sheet.txt")
		}},
		{name: "read-only directory", wantErr: "permission denied", setup: func(t *testing.T, path string) {
			if os.Geteuid() == 0 {
				t.Skip("root writes into a 0500 directory")
			}
			require.NoError(t, os.Chmod(filepath.Dir(path), 0o500))
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
		}},
		{name: "inside the data directory", wantErr: "inside the server's data directory", path: func(_ *testing.T, env *ceremonyEnv, _ string) string {
			return filepath.Join(filepath.Dir(env.cfg.Storage.Database.Path), "sheet.txt")
		}},
		{name: "disk full", wantErr: "no space left on device", setup: func(t *testing.T, _ string) {
			orig := writeRecoveryKeyFile
			t.Cleanup(func() { writeRecoveryKeyFile = orig })
			writeRecoveryKeyFile = func(f *os.File, content []byte) (int, error) {
				n, _ := f.Write(content[:len(content)/2]) // a partial sheet reached the disk
				return n, syscall.ENOSPC
			}
		}},
		{name: "read-back differs", wantErr: "differs from what was written; the file was deleted", setup: func(t *testing.T, _ string) {
			orig := readBackRecoverySheet
			t.Cleanup(func() { readBackRecoverySheet = orig })
			readBackRecoverySheet = func(string) ([]byte, error) { return []byte("not the sheet"), nil }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			path := filepath.Join(dir, "sheet.txt")
			if tc.path != nil {
				path = tc.path(t, env, dir)
			}
			if tc.setup != nil {
				tc.setup(t, path)
			}
			key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = path })
			require.Error(t, r.err)
			assert.Contains(t, r.err.Error(), tc.wantErr)
			assert.Contains(t, r.err.Error(), "NOT stored")
			assert.NotContains(t, r.out, "Recovery key stored")
			requireKeyNowhere(t, key, r.texts()...)
			env.requireUnchanged(t)
			info, lerr := os.Lstat(path)
			switch tc.kept {
			case "":
				assert.True(t, os.IsNotExist(lerr), "a file was left at %s", path)
			case "link":
				require.NoError(t, lerr)
				assert.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink was replaced")
			case "fifo":
				require.NoError(t, lerr)
				assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "the FIFO was replaced")
			default:
				body, err := os.ReadFile(path) // #nosec G304 -- test file
				require.NoError(t, err)
				assert.Equal(t, tc.kept, string(body), "the existing file was overwritten")
			}
		})
	}
}

func TestRotateUnattended_RecoveryKeyFile_StoresAfterTheSheet(t *testing.T) {
	for _, tty := range []bool{false, true} {
		name := "no terminal"
		if tty {
			name = "on a terminal the flag still selects the file"
		}
		t.Run(name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
				seedAdminUser(t, context.Background(), store, "ops", "ops@example.com", "Correct-Horse-9")
				return nil
			}))
			sheet := sheetPath(t)
			// The sheet is complete on disk while the stored key is still the old one.
			origRead := readBackRecoverySheet
			t.Cleanup(func() { readBackRecoverySheet = origRead })
			readBackRecoverySheet = func(path string) ([]byte, error) {
				env.requireUnchanged(t)
				return origRead(path)
			}
			var out io.Writer
			if tty {
				out = &fakeTerminalOut{}
			}
			key, r := rotateUnattended(t, tty, out, func() { rotateRecoveryKeyFile = sheet })
			require.NoError(t, r.err)
			keyID := recoveryKeyID(recoverykey.HashNormalized(key))
			assert.Equal(t, "Recovery key stored (key id "+keyID+", generation 2). Recovery sheet: "+sheet+"\n", r.out)
			requireKeyNowhere(t, key, r.texts()...)

			info, err := os.Lstat(sheet)
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular())
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			fromSheet := keyFromSheet(t, sheet)
			rec := env.record(t)
			assert.Equal(t, 2, rec.KeyVersion)
			assert.True(t, recoverykey.Verify(fromSheet, rec.KeyHash), "the key in the sheet does not verify")
			assert.False(t, recoverykey.Verify(env.oldKey, rec.KeyHash), "the old key still verifies")
			require.NotNil(t, rec.RotatedAt)
			assert.Equal(t, time.UTC, rec.CreatedAt.Location())

			db, err := gorm.Open(sqlite.Open(env.cfg.Storage.Database.Path), &gorm.Config{})
			require.NoError(t, err)
			t.Cleanup(func() { closeGormDB(db) })
			var audits []models.AuditEvent
			require.NoError(t, db.Where("event_type = ?", "admin.recovery_key.rotated").Find(&audits).Error)
			require.Len(t, audits, 1, "one audit event")
			var notes []models.Notification
			require.NoError(t, db.Where("title = ?", "Recovery key rotated").Find(&notes).Error)
			require.Len(t, notes, 1, "one notification for the one admin")
			requireKeyNowhere(t, key, audits[0].Description, notes[0].Message)
		})
	}
}

// After the sheet is on disk, a store that fails or a signal removes it again:
// no file is left holding a key that was never activated.
func TestRotateUnattended_RecoveryKeyFile_NotStored_SheetRemoved(t *testing.T) {
	t.Run("another writer changed the stored key", func(t *testing.T) {
		env := newCeremonyEnv(t)
		sheet := sheetPath(t)
		origRead := readBackRecoverySheet
		t.Cleanup(func() { readBackRecoverySheet = origRead })
		readBackRecoverySheet = func(path string) ([]byte, error) {
			require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
				return store.SetRecoveryKeyRecord(context.Background(), &models.RecoveryKeyRecord{KeyHash: "other-verifier", KeyVersion: 5, CreatedAt: time.Now().UTC()})
			}))
			return origRead(path)
		}
		key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "NOT stored")
		assert.Contains(t, r.err.Error(), sheet+" was deleted")
		assert.NotContains(t, r.out, "Recovery key stored")
		requireKeyNowhere(t, key, r.texts()...)
		requireGone(t, sheet)
		rec := env.record(t)
		assert.Equal(t, "other-verifier", rec.KeyHash, "the other writer's record was overwritten")
		assert.Equal(t, 5, rec.KeyVersion)
	})
	t.Run("signal after the sheet was written", func(t *testing.T) {
		env := newCeremonyEnv(t)
		key, _ := pinCeremonyKey(t)
		sheet := sheetPath(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		origRead := readBackRecoverySheet
		t.Cleanup(func() { readBackRecoverySheet = origRead })
		readBackRecoverySheet = func(path string) ([]byte, error) { cancel(); return origRead(path) }
		var out bytes.Buffer
		var err error
		stdout, _ := captureStdout(t, func() error {
			err = runRecoveryKeyUnattended(ctx, env.cfg, &out, recoveryKeyDelivery{sheetPath: sheet})
			return nil
		})
		require.Error(t, err)
		assert.Equal(t, 130, exitCodeOf(err))
		requireKeyNowhere(t, key, out.String(), stdout, err.Error())
		requireGone(t, sheet)
		env.requireUnchanged(t)
	})
}

type failingRecipient struct{}

func (failingRecipient) Wrap([]byte) ([]*age.Stanza, error) {
	return nil, errors.New("recipient refused the file key")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, syscall.EPIPE }

// decryptRotateArmor opens the first age armor block in text with id.
func decryptRotateArmor(t *testing.T, text string, id age.Identity) string {
	t.Helper()
	start := strings.Index(text, armor.Header)
	end := strings.Index(text, armor.Footer)
	require.True(t, start >= 0 && end > start, "no age armor in:\n%s", text)
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(text[start:end+len(armor.Footer)])), id)
	require.NoError(t, err)
	plain, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(plain)
}

// With --recipient the key is encrypted and written out before it is stored.
// Red on main: the verifier was stored first, so each of these failures burned
// the old key ("the key WAS rotated").
func TestRotateUnattended_Recipient_FailureStoresNothing(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	t.Run("invalid recipient", func(t *testing.T) {
		env := newCeremonyEnv(t)
		key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyRecipient = "age1notavalidrecipient" })
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "--recipient")
		assert.Zero(t, r.generated)
		requireKeyNowhere(t, key, r.texts()...)
		env.requireUnchanged(t)
	})
	t.Run("encryption fails", func(t *testing.T) {
		env := newCeremonyEnv(t)
		key, _ := pinCeremonyKey(t)
		output := filepath.Join(t.TempDir(), "key.age")
		var out bytes.Buffer
		err := runRecoveryKeyUnattended(context.Background(), env.cfg, &out, recoveryKeyDelivery{recipient: failingRecipient{}, outputPath: output})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "NOT stored")
		assert.Contains(t, err.Error(), "recipient refused the file key")
		requireKeyNowhere(t, key, out.String(), err.Error())
		requireGone(t, output)
		env.requireUnchanged(t)
	})
	t.Run("output file exists", func(t *testing.T) {
		env := newCeremonyEnv(t)
		output := filepath.Join(t.TempDir(), "key.age")
		require.NoError(t, os.WriteFile(output, []byte("keep me"), 0o600))
		_, r := rotateUnattended(t, false, nil, func() {
			rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput = id.Recipient().String(), output
		})
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "already exists")
		body, err := os.ReadFile(output) // #nosec G304 -- test file
		require.NoError(t, err)
		assert.Equal(t, "keep me", string(body))
		env.requireUnchanged(t)
	})
	t.Run("output disk full", func(t *testing.T) {
		env := newCeremonyEnv(t)
		output := filepath.Join(t.TempDir(), "key.age")
		orig := writeRecoveryKeyFile
		t.Cleanup(func() { writeRecoveryKeyFile = orig })
		writeRecoveryKeyFile = func(*os.File, []byte) (int, error) { return 0, syscall.ENOSPC }
		_, r := rotateUnattended(t, false, nil, func() {
			rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput = id.Recipient().String(), output
		})
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "no space left on device")
		assert.NotContains(t, r.out, armor.Header, "the encrypted key was printed instead: nobody asked for that")
		requireGone(t, output)
		env.requireUnchanged(t)
	})
	t.Run("output to a broken pipe", func(t *testing.T) {
		env := newCeremonyEnv(t)
		_, r := rotateUnattended(t, false, failingWriter{}, func() { rotateRecoveryKeyRecipient = id.Recipient().String() })
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "NOT stored")
		env.requireUnchanged(t)
	})
	t.Run("output is the null device", func(t *testing.T) {
		env := newCeremonyEnv(t)
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = null.Close() })
		_, r := rotateUnattended(t, false, null, func() { rotateRecoveryKeyRecipient = id.Recipient().String() })
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "the encrypted key would be lost")
		assert.Zero(t, r.generated)
		env.requireUnchanged(t)
	})
	t.Run("store fails after the encrypted key was printed", func(t *testing.T) {
		env := newCeremonyEnv(t)
		out := &writerFunc{}
		out.fn = func(p []byte) (int, error) { // the first write is the encrypted key
			if out.n == 0 {
				require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
					return store.SetRecoveryKeyRecord(context.Background(), &models.RecoveryKeyRecord{KeyHash: "other-verifier", KeyVersion: 5, CreatedAt: time.Now().UTC()})
				}))
			}
			out.n++
			return len(p), nil
		}
		_, r := rotateUnattended(t, false, out, func() { rotateRecoveryKeyRecipient = id.Recipient().String() })
		require.Error(t, r.err)
		assert.Contains(t, r.err.Error(), "the encrypted key printed above is not valid: destroy it")
		assert.Equal(t, "other-verifier", env.record(t).KeyHash)
	})
}

type writerFunc struct {
	fn func([]byte) (int, error)
	n  int
}

func (w *writerFunc) Write(p []byte) (int, error) { return w.fn(p) }

func TestRotateUnattended_Recipient_DeliveredThenStored(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	t.Run("to --output", func(t *testing.T) {
		env := newCeremonyEnv(t)
		output := filepath.Join(t.TempDir(), "key.age")
		key, r := rotateUnattended(t, false, nil, func() {
			rotateRecoveryKeyRecipient, rotateRecoveryKeyOutput = id.Recipient().String(), output
		})
		require.NoError(t, r.err)
		requireKeyNowhere(t, key, r.texts()...)
		assert.Contains(t, r.out, "generation 2). Age-encrypted key: "+output+" (mode 0600)")
		assert.NotContains(t, r.out, armor.Header)
		info, err := os.Stat(output)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		body, err := os.ReadFile(output) // #nosec G304 -- test file
		require.NoError(t, err)
		plain := decryptRotateArmor(t, string(body), id)
		assert.Regexp(t, `^[A-HJ-NP-Z2-9]{5}(-[A-HJ-NP-Z2-9]{5}){9}-[A-HJ-NP-Z2-9]{2}$`, plain)
		rec := env.record(t)
		assert.Equal(t, 2, rec.KeyVersion)
		assert.True(t, recoverykey.Verify(plain, rec.KeyHash))
	})
	t.Run("to the output", func(t *testing.T) {
		env := newCeremonyEnv(t)
		key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyRecipient = id.Recipient().String() })
		require.NoError(t, r.err)
		requireKeyNowhere(t, key, r.texts()...)
		assert.Less(t, strings.Index(r.out, armor.Header), strings.Index(r.out, "Recovery key stored"), "the stored line came before the encrypted key")
		rec := env.record(t)
		assert.Equal(t, 2, rec.KeyVersion)
		assert.True(t, recoverykey.Verify(decryptRotateArmor(t, r.out, id), rec.KeyHash))
		assert.Contains(t, r.errOut, "not quantum-resistant")
	})
}
