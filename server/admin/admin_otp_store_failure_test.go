package admin

// ADMIN-OTP-DELIVERY-1: recover-admin and reset-mfa show the one-time password
// before they store it, so a store that fails afterwards must say the password
// on the screen was not set, and must have changed nothing.

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
)

// otpStoreCase runs one command's perform function on store with deliver.
type otpStoreCase struct {
	name string
	// setup seeds the target on a fresh store and returns the store, the
	// target's id and the recovery key.
	setup func(t *testing.T, ctx context.Context) (storage.Storage, uint, string)
	run   func(ctx context.Context, store storage.Storage, ref, key string, deliver otpDelivery) error
}

func otpStoreCases() []otpStoreCase {
	return []otpStoreCase{
		{
			name: "recover-admin",
			setup: func(t *testing.T, ctx context.Context) (storage.Storage, uint, string) {
				store := newRecoverAdminTestStore(t)
				u := seedAdminUser(t, ctx, store, "otp-store-admin", "otp-store-admin@example.com", "OldPassw0rd!")
				return store, u.ID, seedRecoveryKey(t, ctx, store)
			},
			run: func(ctx context.Context, store storage.Storage, ref, key string, deliver otpDelivery) error {
				_, err := performRecoverAdminDelivering(ctx, store, ref, key, false, 0, false, deliver)
				return err
			},
		},
		{
			name: "reset-mfa",
			setup: func(t *testing.T, ctx context.Context) (storage.Storage, uint, string) {
				store := newResetMFATestStore(t)
				u := seedEnrolledUser(t, ctx, store, "otpstoreuser")
				return store, u.ID, seedRecoveryKey(t, ctx, store)
			},
			run: func(ctx context.Context, store storage.Storage, ref, key string, deliver otpDelivery) error {
				_, err := performResetMFADelivering(ctx, store, ref, key, false, 0, deliver)
				return err
			},
		},
	}
}

// recordingDelivery is an otpDelivery that keeps the password it was given.
func recordingDelivery(got *string) otpDelivery {
	return func(otp string, _ time.Time) error { *got = otp; return nil }
}

// A store that fails after the password was delivered changes nothing and says
// the password shown was not set.
func TestOTPCommands_StoreFailsAfterDelivery_SaysNotSet(t *testing.T) {
	for _, c := range otpStoreCases() {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			store, id, key := c.setup(t, ctx)
			before, err := store.GetUser(ctx, id)
			require.NoError(t, err)
			failing := storagetest.Hooked(store, &storagetest.StoreHooks{
				WithTransaction: func(storage.Storage, context.Context, func(storage.Storage) error) error {
					return errors.New("database went away")
				},
			})

			var shown string
			err = c.run(ctx, failing, strconv.FormatUint(uint64(id), 10), key, recordingDelivery(&shown))

			require.Error(t, err)
			assert.NotEmpty(t, shown, "the password was not delivered before the store")
			assert.Contains(t, err.Error(), "NOT set and does not work")
			after, gerr := store.GetUser(ctx, id)
			require.NoError(t, gerr)
			assert.Equal(t, before.PasswordHash, after.PasswordHash)
		})
	}
}

// A delivery that fails stores nothing and never reaches the transaction.
func TestOTPCommands_DeliveryFails_NoTransaction(t *testing.T) {
	for _, c := range otpStoreCases() {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			store, id, key := c.setup(t, ctx)
			before, err := store.GetUser(ctx, id)
			require.NoError(t, err)
			txRan := false
			watched := storagetest.Hooked(store, &storagetest.StoreHooks{
				WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
					txRan = true
					return next.WithTransaction(ctx, fn)
				},
			})

			err = c.run(ctx, watched, strconv.FormatUint(uint64(id), 10), key,
				func(string, time.Time) error { return errors.New("broken pipe") })

			require.Error(t, err)
			assert.Contains(t, err.Error(), "nothing was changed")
			assert.False(t, txRan, "the reset transaction ran although the password was not delivered")
			after, gerr := store.GetUser(ctx, id)
			require.NoError(t, gerr)
			assert.Equal(t, before.PasswordHash, after.PasswordHash)
		})
	}
}
