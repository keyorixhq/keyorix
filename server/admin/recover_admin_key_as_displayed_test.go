package admin

// F3 of the recovery-key ceremony review: the ceremony shows the key on two lines
// (writeKey: six groups, a line break, the other five), on the screen and on the
// sheet, and recover-admin read one line, so the key entered as shown was refused
// and audited as a failed attempt. These tests give recover-admin the key in the
// forms an operator does, through Execute as the binary runs it, on a real store:
// SQLite after a real rotation ceremony, and PostgreSQL (KEYORIX_TEST_PG_DSN).

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keyInputUser = "ops@example.com"

// keyInputEnv is an install with one admin (keyInputUser) whose recovery key
// was rotated once: key is the current key, oldKey the one before, both as
// normalised symbols; sheet is the key lines of the current key's sheet.
type keyInputEnv struct {
	key, oldKey []byte
	sheet       string
}

// sheetKeyLines returns the key lines of a sheet recoverySheetContent wrote:
// the lines between "Recovery key:" and the blank line after them.
func sheetKeyLines(t *testing.T, sheet []byte) string {
	t.Helper()
	_, rest, ok := bytes.Cut(sheet, []byte("Recovery key:\n"))
	require.True(t, ok, "the sheet has no \"Recovery key:\" line")
	lines, _, ok := bytes.Cut(rest, []byte("\n\n"))
	require.True(t, ok, "the key lines are not followed by a blank line")
	return string(lines) + "\n"
}

// renderedKeyLines is sheetKeyLines of the sheet recoverySheetContent renders for key.
func renderedKeyLines(t *testing.T, key []byte) string {
	t.Helper()
	sheet, err := recoverySheetContent(recoverySheetMeta{}, key, recoveryKeyID(recoverykey.HashNormalized(key)), 1, false)
	require.NoError(t, err)
	defer clear(sheet)
	return sheetKeyLines(t, sheet)
}

// newKeyInputEnvSQLite rotates the key with the real ceremony and takes the
// key lines from the sheet the ceremony saved.
func newKeyInputEnvSQLite(t *testing.T) *keyInputEnv {
	env := newCeremonyEnv(t)
	require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
		seedAdminUser(t, context.Background(), store, "ops", keyInputUser, "Correct-Horse-9")
		return nil
	}))
	key, group7 := pinCeremonyKey(t)
	sheet := sheetPath(t)
	out, err := rotateOnFakeTerminal(t, "s\n"+sheet+"\nc\n"+group7+"\n")
	require.NoError(t, err, "output:\n%s", out)
	require.Equal(t, 2, env.record(t).KeyVersion)
	body, err := os.ReadFile(sheet) // #nosec G304 -- test file
	require.NoError(t, err)
	stdinNotATerminal(t)
	return &keyInputEnv{key: key, oldKey: []byte(recoverykey.Normalize(env.oldKey)), sheet: sheetKeyLines(t, body)}
}

// newKeyInputEnvPostgres stores generation 1, then generation 2, of the
// verifier on a fresh PostgreSQL database, as a rotation leaves it.
func newKeyInputEnvPostgres(t *testing.T) *keyInputEnv {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	require.NoError(t, i18n.InitializeForTesting())
	origCfg := configPathFlag
	t.Cleanup(func() { configPathFlag = origCfg })
	configPathFlag = writeSealAnchorPGConfig(t, t.TempDir(), dsn)
	cfg, err := loadConfig()
	require.NoError(t, err)
	store, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	ctx := context.Background()
	seedAdminUser(t, ctx, store, "ops", keyInputUser, "Correct-Horse-9")
	env := &keyInputEnv{}
	for gen, k := range []*[]byte{&env.oldKey, &env.key} {
		*k, err = recoverykey.GenerateSymbols()
		require.NoError(t, err)
		require.NoError(t, store.SetRecoveryKeyRecord(ctx, &models.RecoveryKeyRecord{
			KeyHash: recoverykey.HashNormalized(*k), KeyVersion: gen + 1, CreatedAt: time.Now(),
		}))
	}
	env.sheet = renderedKeyLines(t, env.key)
	stdinNotATerminal(t)
	return env
}

// stdinNotATerminal makes readRecoveryKeyFromStdin take the piped-input path
// whatever the test process's own stdin is.
func stdinNotATerminal(t *testing.T) {
	t.Helper()
	orig := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = orig })
}

// runRecoverAdminCommand runs `admin recover-admin --recovery-key -` through
// Execute with stdin holding input, and returns the exit code, stdout and stderr.
func runRecoverAdminCommand(t *testing.T, input string) (code int, stdout, stderr string) {
	t.Helper()
	withStdin(t, input)
	stderr = captureStderr(t, func() {
		stdout, _ = captureStdout(t, func() error {
			code = Execute([]string{"recover-admin", "--config", configPathFlag, "--user", keyInputUser, "--recovery-key", "-"})
			return nil
		})
	})
	return code, stdout, stderr
}

// recoverAdminAuditRows returns the descriptions of the audit rows of action.
func recoverAdminAuditRows(t *testing.T, action string) []string {
	t.Helper()
	cfg, err := loadConfig()
	require.NoError(t, err)
	var rows []string
	require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
		events, _, err := store.GetAuditLogs(context.Background(), &corestorage.AuditFilter{Action: &action, PageSize: 100})
		for _, ev := range events {
			rows = append(rows, ev.Description)
		}
		return err
	}))
	return rows
}

// keyGroups returns the five-symbol groups of key, the unit an operator copies.
func keyGroups(key []byte) []string {
	var groups []string
	for i := 0; i+recoverykey.GroupSize <= len(key); i += recoverykey.GroupSize {
		groups = append(groups, string(key[i:i+recoverykey.GroupSize]))
	}
	return groups
}

func TestRecoverAdmin_KeyAsDisplayed_SQLite(t *testing.T) {
	testRecoverAdminKeyAsDisplayed(t, newKeyInputEnvSQLite(t))
}

func TestRecoverAdmin_KeyAsDisplayed_Postgres(t *testing.T) {
	testRecoverAdminKeyAsDisplayed(t, newKeyInputEnvPostgres(t))
}

func testRecoverAdminKeyAsDisplayed(t *testing.T, env *keyInputEnv) {
	// The premise of F3, guarded so this test cannot pass vacuously: the sheet
	// shows the key on two lines.
	lines := strings.Split(strings.TrimSuffix(env.sheet, "\n"), "\n")
	require.Len(t, lines, 2, "the sheet no longer shows the key on two lines:\n%s", env.sheet)
	require.Equal(t, string(env.key), recoverykey.Normalize(env.sheet), "the sheet's key lines are not the stored key")

	sym := string(env.key)
	oneLine := strings.TrimSpace(lines[0]) + "-" + strings.TrimSpace(lines[1])
	const mismatch = "Error: recover-admin: recovery key does not match"
	const noKey = "Error: no recovery key read from stdin"
	cases := []struct {
		name, input string
		wantErr     string // "" = recovered
	}{
		{"the key lines of the sheet", env.sheet, ""},
		{"one line", oneLine + "\n", ""},
		{"one line without a newline", oneLine, ""},
		{"two lines with trailing spaces and CRLF", lines[0] + "   \r\n" + lines[1] + " \t\r\n", ""},
		{"three lines, re-wrapped", sym[:20] + "\n" + sym[20:40] + "\n" + sym[40:] + "\n", ""},
		{"lower case", strings.ToLower(env.sheet), ""},
		{"a blank line before the key", "\n" + env.sheet, ""},
		{"the second line missing", lines[0] + "\n", mismatch},
		{"the first line missing", lines[1] + "\n", mismatch},
		{"the key before the rotation, as shown", renderedKeyLines(t, env.oldKey), mismatch},
		{"empty stdin", "", noKey},
		{"only blank lines", "\n\r\n  \n", noKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failedBefore := len(recoverAdminAuditRows(t, "admin.recover_admin_failed"))
			okBefore := len(recoverAdminAuditRows(t, "admin.recover_admin"))
			code, stdout, stderr := runRecoverAdminCommand(t, tc.input)

			failed := recoverAdminAuditRows(t, "admin.recover_admin_failed")
			recovered := recoverAdminAuditRows(t, "admin.recover_admin")
			switch tc.wantErr {
			case "":
				assert.Equal(t, 0, code, "stderr:\n%s", stderr)
				assert.Contains(t, stdout, "Recovered admin account: ops")
				assert.Len(t, failed, failedBefore, "a recovery was also audited as a failed attempt")
				assert.Len(t, recovered, okBefore+1, "one recovery, one audit row")
			case mismatch:
				assert.Equal(t, 1, code)
				assert.Contains(t, stderr, mismatch)
				assert.Len(t, failed, failedBefore+1, "a refused key counts as exactly one attempt")
				assert.Len(t, recovered, okBefore)
			default:
				assert.Equal(t, 1, code)
				assert.Contains(t, stderr, tc.wantErr)
				assert.Len(t, failed, failedBefore, "no key read is not an attempt")
				assert.Len(t, recovered, okBefore)
			}
			for _, k := range [][]byte{env.key, env.oldKey} {
				for _, g := range keyGroups(k) {
					assert.NotContains(t, stdout+stderr, g, "a key group reached the output")
					for _, row := range failed {
						assert.NotContains(t, row, g, "a key group reached the audit row")
					}
				}
			}
		})
	}
}
