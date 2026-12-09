package admin

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// pinCeremonyKey makes the ceremony generate a fixed key and ask for group 7,
// and returns the key and that group.
func pinCeremonyKey(t *testing.T) (key []byte, group7 string) {
	t.Helper()
	k, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	origGen, origPick := generateRecoveryKeySymbols, pickRecoveryCheckGroup
	t.Cleanup(func() { generateRecoveryKeySymbols, pickRecoveryCheckGroup = origGen, origPick })
	generateRecoveryKeySymbols = func() ([]byte, error) { return append([]byte(nil), k...), nil }
	pickRecoveryCheckGroup = func(groups int) (int, error) {
		require.Equal(t, 10, groups, "the check must pick from the ten full groups")
		return 7, nil
	}
	return k, strings.ToLower(string(k[30:35]))
}

// scriptedInput yields prefix, then calls then() and yields what it returns,
// then blocks until the test ends (a terminal nobody types on).
type scriptedInput struct {
	prefix *strings.Reader
	then   func() string
	once   sync.Once
	rest   *strings.Reader
	block  chan struct{}
}

func newScriptedInput(t *testing.T, prefix string, then func() string) *scriptedInput {
	s := &scriptedInput{prefix: strings.NewReader(prefix), then: then, block: make(chan struct{})}
	t.Cleanup(func() { close(s.block) })
	return s
}

func (s *scriptedInput) Read(p []byte) (int, error) {
	if s.prefix.Len() > 0 {
		return s.prefix.Read(p)
	}
	s.once.Do(func() {
		if s.then != nil {
			s.rest = strings.NewReader(s.then())
		}
	})
	if s.rest != nil && s.rest.Len() > 0 {
		return s.rest.Read(p)
	}
	<-s.block
	return 0, io.EOF
}

func sheetPath(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return filepath.Join(dir, "sheet.txt")
}

func requireGone(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err), "%s was left behind", path)
}

func TestRotateCeremony_RightCheck_StoresKeyAuditsAndNotifies(t *testing.T) {
	env := newCeremonyEnv(t)
	require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
		seedAdminUser(t, context.Background(), store, "ops", "ops@example.com", "Correct-Horse-9")
		return nil
	}))
	key, group7 := pinCeremonyKey(t)
	keyID := recoveryKeyID(recoverykey.HashNormalized(key))
	sheet := sheetPath(t)

	out, err := rotateOnFakeTerminal(t, "s\n"+sheet+"\nq\nc\n11111\n"+group7+"\n")
	require.NoError(t, err, "output:\n%s", out)

	assert.Contains(t, out, "Admin recovery key   key id "+keyID+", generation 2")
	assert.Contains(t, out, "  "+string(key[0:5])+"-"+string(key[5:10]))
	for _, r := range recoveryKeyStorageRules {
		assert.Contains(t, out, "  - "+r)
	}
	assert.Contains(t, out, "Saved "+sheet+" (0600). Read it back: matches.")
	assert.Contains(t, out, "▀", "q shows the QR code")
	assert.Contains(t, out, "\x1b[2J\x1b[3J", "c erases the screen and the scrollback")
	assert.Contains(t, out, "That is not group 7. 2 tries left.")
	assert.Contains(t, out, "Recovery key stored (key id "+keyID+", generation 2). recover-admin can now be used on this host.")
	assert.Contains(t, out, recoveryKeyLocalKEKLine)
	erased := out[strings.Index(out, "\x1b[3J"):]
	assert.NotContains(t, erased, string(key[0:5])+"-", "the key is shown again after the erase")

	rec := env.record(t)
	assert.Equal(t, 2, rec.KeyVersion)
	assert.True(t, recoverykey.Verify(string(key), rec.KeyHash), "the new key does not verify")
	assert.False(t, recoverykey.Verify(env.oldKey, rec.KeyHash), "the old key still verifies")

	info, err := os.Stat(sheet)
	require.NoError(t, err, "the sheet of a stored key must stay")
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	body, err := os.ReadFile(sheet) // #nosec G304 -- test file
	require.NoError(t, err)
	assert.Contains(t, string(body), "Key id:     "+keyID+" (generation 2)")
	assert.Contains(t, string(body), "  "+string(key[30:35])+"-"+string(key[35:40])+"-")

	db, err := gorm.Open(sqlite.Open(env.cfg.Storage.Database.Path), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { closeGormDB(db) })
	var audits, notes int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "admin.recovery_key.rotated").Count(&audits).Error)
	require.NoError(t, db.Model(&models.Notification{}).Where("title = ?", "Recovery key rotated").Count(&notes).Error)
	assert.Equal(t, int64(1), audits, "one audit event")
	assert.Equal(t, int64(1), notes, "one notification for the one admin")
}

func TestRotateCeremony_Signal_StoresNothing(t *testing.T) {
	for _, tc := range []struct{ name, prefix string }{
		{"at the menu", "s\n%SHEET%\n"},
		{"at the check", "s\n%SHEET%\nc\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			sheet := sheetPath(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// Once every typed line was read, the signal arrives.
			in := newScriptedInput(t, strings.ReplaceAll(tc.prefix, "%SHEET%", sheet), func() string { cancel(); return "" })
			out := &fakeTerminalOut{}
			var err error
			_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(ctx, env.cfg, in, out); return nil })
			require.Error(t, err)
			assert.Equal(t, 130, exitCodeOf(err))
			assert.Contains(t, out.String(), "Deleted "+sheet)
			env.requireUnchanged(t)
			requireGone(t, sheet)
		})
	}
}

func TestRotateCeremony_IdleTimeout_StoresNothing(t *testing.T) {
	env := newCeremonyEnv(t)
	orig := recoveryCeremonyIdle
	t.Cleanup(func() { recoveryCeremonyIdle = orig })
	recoveryCeremonyIdle = 200 * time.Millisecond
	sheet := sheetPath(t)
	in := newScriptedInput(t, "s\n"+sheet+"\n", nil)
	out := &fakeTerminalOut{}
	var err error
	_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(context.Background(), env.cfg, in, out); return nil })
	require.Error(t, err)
	assert.Equal(t, 1, exitCodeOf(err))
	assert.Contains(t, out.String(), "Timed out after 200ms; nothing was changed.")
	env.requireUnchanged(t)
	requireGone(t, sheet)
}

// A storage failure after a right check stores nothing and deletes the sheets:
// here the stored record changes under the ceremony (another writer), which the
// final write refuses.
func TestRotateCeremony_StorageFailureAfterCheck_StoresNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
	}{
		{"a newer generation", 5},
		{"the same generation with another verifier", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			key, group7 := pinCeremonyKey(t)
			sheet := sheetPath(t)
			other := "other-verifier"
			in := newScriptedInput(t, "s\n"+sheet+"\nc\n", func() string {
				require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
					return store.SetRecoveryKeyRecord(context.Background(), &models.RecoveryKeyRecord{KeyHash: other, KeyVersion: tc.version, CreatedAt: time.Now()})
				}))
				return group7 + "\n"
			})
			out := &fakeTerminalOut{}
			var err error
			_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(context.Background(), env.cfg, in, out); return nil })
			require.Error(t, err)
			assert.Equal(t, 1, exitCodeOf(err))
			assert.Contains(t, out.String(), "NOT stored: the key you saved is not valid. Destroy it.")
			assert.Contains(t, out.String(), "Deleted "+sheet)
			rec := env.record(t)
			assert.Equal(t, other, rec.KeyHash, "the ceremony overwrote another writer's record")
			assert.False(t, recoverykey.Verify(string(key), rec.KeyHash))
			requireGone(t, sheet)
		})
	}
}

// Without --recipient on a terminal the ceremony runs; with --recipient it
// does not (the encrypted print stays as before).
func TestRotateCeremony_NotRunWithoutTerminalOutput(t *testing.T) {
	assert.False(t, outputIsTerminal(io.Discard))
	assert.True(t, outputIsTerminal(&fakeTerminalOut{}))
	f, err := os.Create(filepath.Join(t.TempDir(), "out")) // #nosec G304 -- test file
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	assert.False(t, outputIsTerminal(f), "a regular file is not a terminal")
}

func TestRecoverySheetContent_Template(t *testing.T) {
	key, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	meta := recoverySheetMeta{instance: "keyorix.example.com", host: "keyorix-01", configPath: "/etc/keyorix/keyorix.yaml", user: "ops", uid: "1001"}
	body, err := recoverySheetContent(meta, key, "RK-5AAD42E4", 1, true)
	require.NoError(t, err)
	s := string(body)
	for _, want := range []string{
		"KEYORIX ADMIN RECOVERY SHEET\n============================\n",
		"Instance:   keyorix.example.com (host keyorix-01, config /etc/keyorix/keyorix.yaml)\n",
		"Key id:     RK-5AAD42E4 (generation 1)\n",
		"by host user \"ops\" (uid 1001)\n",
		"Recovery key:\n  " + string(key[0:5]) + "-",
		"Use: keyorix-server admin recover-admin --user <admin> --recovery-key -\n",
		"A key with a higher generation replaces this one: destroy this sheet then.\n" + recoveryKeyLocalKEKLine + "\n",
		"Keep it:\n  - " + recoveryKeyStorageRules[0] + "\n",
		"Stored by: ________________________  Date: ____________  Signature: ________________________\n",
	} {
		assert.Contains(t, s, want)
	}
}
