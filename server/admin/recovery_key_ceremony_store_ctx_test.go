package admin

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// A cancelled signal context at the store must not undo a ceremony whose check
// passed: the record is stored and its sheet stays, never one without the
// other. Red without the fix: the store read the cancelled context, failed,
// the sheet was deleted and the record stayed as it was, so a Ctrl-C after the
// operator confirmed the key lost the whole run; the store is now not
// cancellable, so the run ends stored with its sheet.
func TestRotateCeremony_CancelAtStore_StoresWithItsSheet(t *testing.T) {
	env := newCeremonyEnv(t)
	key, group7 := pinCeremonyKey(t)
	sheet := sheetPath(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	orig := beforeCeremonyStore
	t.Cleanup(func() { beforeCeremonyStore = orig })
	beforeCeremonyStore = cancel // the signal arrives between the check and the store

	in := newScriptedInput(t, "s\n"+sheet+"\nc\n"+group7+"\n", nil)
	out := &fakeTerminalOut{}
	var err error
	_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(ctx, env.cfg, in, out); return nil })
	require.Error(t, ctx.Err(), "the hook did not cancel the context")

	rec := env.record(t)
	_, sheetErr := os.Stat(sheet)
	stored := rec.KeyVersion == 2 && recoverykey.Verify(string(key), rec.KeyHash)
	switch {
	case stored:
		require.NoError(t, sheetErr, "stored without its sheet: the only copy of the key is gone")
		requireSheetHoldsKey(t, sheet, key)
		require.NoError(t, err, "output:\n%s", out.String())
	default:
		env.requireUnchanged(t)
		assert.True(t, os.IsNotExist(sheetErr), "a sheet of a key that was never stored was left")
	}
	assert.True(t, stored, "a passed check followed by a signal must still store the key; output:\n%s", out.String())
}
