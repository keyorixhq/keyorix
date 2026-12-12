package admin

// ADMIN-OTP-DELIVERY-1 item 2 (REVIEW-5378-DEEP-1 LOW-2): a store that returns
// an error is not proof that nothing was stored. A commit whose acknowledgement
// was lost (the connection dropped during COMMIT) leaves the new recovery key
// verifier or the new one-time password hash in the database, and the commands
// deleted the recovery sheet they had delivered, or called the password void.
// Each command now re-reads the record first: stored means success and the
// delivered key is kept; a failed re-read keeps it too.

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// landVerifier writes verifier as generation 2, the state a commit whose
// acknowledgement was lost leaves; storeRecoveryKeyRecord then fails on its
// changed-record check, the error such a commit returns.
func landVerifier(t *testing.T, env *ceremonyEnv, verifier string) {
	t.Helper()
	require.NoError(t, withUsableStorage(env.cfg, func(store storage.Storage) error {
		return store.SetRecoveryKeyRecord(context.Background(), &models.RecoveryKeyRecord{KeyHash: verifier, KeyVersion: 2, CreatedAt: time.Now().UTC()})
	}))
}

func TestRotateUnattended_StoreErrorButStored_SheetKept(t *testing.T) {
	env := newCeremonyEnv(t)
	key, _ := pinCeremonyKey(t)
	sheet := sheetPath(t)
	origRead := readBackRecoverySheet
	t.Cleanup(func() { readBackRecoverySheet = origRead })
	readBackRecoverySheet = func(path string) ([]byte, error) {
		landVerifier(t, env, recoverykey.HashNormalized(key))
		return origRead(path)
	}
	var out bytes.Buffer
	var err error
	_, _ = captureStdout(t, func() error {
		err = runRecoveryKeyUnattended(context.Background(), env.cfg, &out, recoveryKeyDelivery{sheetPath: sheet})
		return nil
	})

	require.NoError(t, err, "output:\n%s", out.String())
	assert.FileExists(t, sheet, "the sheet of the stored key was deleted: the only copy of the working key is gone")
	assert.Equal(t, string(key), strings.ReplaceAll(keyFromSheet(t, sheet), "-", ""))
	assert.Contains(t, out.String(), "Recovery key stored")
	assert.True(t, recoverykey.Verify(string(key), env.record(t).KeyHash))
}

func TestRotateCeremony_StoreErrorButStored_SheetKept(t *testing.T) {
	env := newCeremonyEnv(t)
	key, group7 := pinCeremonyKey(t)
	sheet := sheetPath(t)
	orig := beforeCeremonyStore
	t.Cleanup(func() { beforeCeremonyStore = orig })
	beforeCeremonyStore = func() { landVerifier(t, env, recoverykey.HashNormalized(key)) }

	out, err := rotateOnFakeTerminal(t, "s\n"+sheet+"\nc\n"+group7+"\n")

	require.NoError(t, err, "output:\n%s", out)
	assert.FileExists(t, sheet, "the sheet of the stored key was deleted: the only copy of the working key is gone")
	assert.NotContains(t, out, "NOT stored")
	assert.True(t, recoverykey.Verify(string(key), env.record(t).KeyHash))
}

// The reset transaction committed but returned an error: the password shown is
// the stored one, and the command says the reset is stored.
func TestOTPCommands_StoreErrorButStored_PasswordWorks(t *testing.T) {
	for _, c := range otpStoreCases() {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			store, id, key := c.setup(t, ctx)
			lostAck := storagetest.Hooked(store, &storagetest.StoreHooks{
				WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
					if err := next.WithTransaction(ctx, fn); err != nil {
						return err
					}
					return errors.New("connection reset while waiting for the COMMIT reply")
				},
			})

			var shown string
			var err error
			stderr := captureStderr(t, func() {
				err = c.run(ctx, lostAck, strconv.FormatUint(uint64(id), 10), key, recordingDelivery(&shown))
			})

			require.NoError(t, err, "a committed reset was reported as failed")
			assert.Contains(t, stderr, "the reset is stored")
			u, gerr := store.GetUser(ctx, id)
			require.NoError(t, gerr)
			assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(shown)), "the shown password is not the stored one")
		})
	}
}
