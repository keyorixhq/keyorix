package admin

// ADMIN-OTP-DELIVERY-1 item 2: after a store error the re-read itself can fail.
// The outcome is then unknown, so the delivered recovery key is kept and the
// one-time password is not called void.

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The store fails and the record cannot be read back: the outcome is unknown,
// so the sheet is kept and the error says so.
func TestRotateUnattended_StoreAndRereadFail_SheetKept(t *testing.T) {
	env := newCeremonyEnv(t)
	sheet := sheetPath(t)
	origRead, origReread := readBackRecoverySheet, recoveryKeyStoredAfterError
	t.Cleanup(func() { readBackRecoverySheet, recoveryKeyStoredAfterError = origRead, origReread })
	readBackRecoverySheet = func(path string) ([]byte, error) {
		landVerifier(t, env, "other-verifier") // the store fails on its changed-record check
		return origRead(path)
	}
	recoveryKeyStoredAfterError = func(*config.Config, string) (bool, error) { return false, errors.New("database went away") }
	var out bytes.Buffer
	var err error
	_, _ = captureStdout(t, func() error {
		err = runRecoveryKeyUnattended(context.Background(), env.cfg, &out, recoveryKeyDelivery{sheetPath: sheet})
		return nil
	})

	require.Error(t, err)
	assert.FileExists(t, sheet, "the sheet was deleted although it is unknown whether its key was stored")
	assert.Contains(t, err.Error(), sheet+" was KEPT")
	assert.Contains(t, err.Error(), "unknown whether the new key was stored")
}

// The transaction failed and the account cannot be read back: the error says
// the outcome is unknown instead of calling the password void.
func TestOTPCommands_StoreAndRereadFail_OutcomeUnknown(t *testing.T) {
	for _, c := range otpStoreCases() {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			store, id, key := c.setup(t, ctx)
			txFailed := false
			broken := storagetest.Hooked(store, &storagetest.StoreHooks{
				WithTransaction: func(storage.Storage, context.Context, func(storage.Storage) error) error {
					txFailed = true
					return errors.New("database went away")
				},
				GetUser: func(next storage.Storage, ctx context.Context, uid uint) (*models.User, error) {
					if txFailed {
						return nil, errors.New("database still away")
					}
					return next.GetUser(ctx, uid)
				},
			})

			var shown string
			err := c.run(ctx, broken, strconv.FormatUint(uint64(id), 10), key, recordingDelivery(&shown))

			require.Error(t, err)
			assert.Contains(t, err.Error(), "it is unknown whether the one-time password shown above was set")
			assert.NotContains(t, err.Error(), "NOT set")
		})
	}
}
