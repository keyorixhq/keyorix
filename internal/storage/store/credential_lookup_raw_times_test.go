package store

// The raw credential lookup scans its three time columns through storedTime
// (assignCredentialTimes). Golden check: every NULL/non-NULL combination reads
// back as the instants written, on SQLite and (KEYORIX_TEST_PG_DSN) Postgres.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The fixture keeps a fixed +02:00 zone on purpose: on the production SQLite
// dialect (modernc) such a value comes back from the driver as text, and
// storedTime (stored_time.go) decodes it (#5320, SQLITE-FIDELITY-1). Writers on
// the credential tables store UTC since SQLITE-UTC-NOWFUNC-1 (BeforeSave on
// expires_at, UTC NowFunc and c.now().UTC() on created_at, UTC touches on
// last_used_at, normalizeTimesToUTC on restore), so only a row zoned by an
// earlier release still holds the form; the lookup reads it either way.
//
// The comparison is by instant, per field: the raw scan returns a text-decoded
// value in UTC and a driver-decoded one in the zone the driver gives it.
func TestCredentialLookupRaw_TimesMatchDirectScan(t *testing.T) {
	for _, backend := range principalPermBackends(t) {
		t.Run(backend, func(t *testing.T) {
			ls, _ := newPrincipalPermStorage(t, backend)
			require.NoError(t, ls.db.AutoMigrate(&models.MachineIdentityCredential{}))
			w := ppWorld{t: t, ls: ls}
			ctx := context.Background()
			mid := w.machine(w.project())
			at := time.Date(2026, 3, 4, 5, 6, 7, 891011000, time.FixedZone("x", 2*3600))
			for i, shape := range []struct{ lastUsed, expires bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
				hash := w.name("times-hash")
				cred := &models.MachineIdentityCredential{
					MachineIdentityID: mid, Name: hash, TokenHash: hash, TokenPrefix: "kx_",
					AllowedCIDRs: strings.Repeat(`["10.0.0.0/8"]`, i%2), Revoked: i == 3,
					CreatedAt: at.Add(time.Duration(i) * time.Hour), Classification: "internal",
				}
				if shape.lastUsed {
					lu := at.Add(time.Minute)
					cred.LastUsedAt = &lu
				}
				if shape.expires {
					ex := at.Add(48 * time.Hour)
					cred.ExpiresAt = &ex
				}
				require.NoError(t, ls.db.Create(cred).Error)

				got, gotState, handled, err := ls.getMachineIdentityCredentialWithIdentityStateByHashRaw(ctx, hash)
				require.True(t, handled)
				require.NoError(t, err)
				require.Equal(t, "active", gotState)
				require.Equal(t, cred.ID, got.ID)
				require.Equal(t, cred.AllowedCIDRs, got.AllowedCIDRs)
				require.Equal(t, cred.Revoked, got.Revoked)
				require.Truef(t, got.CreatedAt.Equal(cred.CreatedAt), "shape %+v created_at %v want %v", shape, got.CreatedAt, cred.CreatedAt)
				require.Equal(t, shape.lastUsed, got.LastUsedAt != nil)
				require.Equal(t, shape.expires, got.ExpiresAt != nil)
				if shape.lastUsed {
					require.True(t, got.LastUsedAt.Equal(*cred.LastUsedAt), "shape %+v last_used_at", shape)
				}
				if shape.expires {
					require.True(t, got.ExpiresAt.Equal(*cred.ExpiresAt), "shape %+v expires_at", shape)
				}
			}
		})
	}
}

// A NULL created_at stays an error, as it was when scanned into a time.Time.
func TestAssignCredentialTimes_NullCreatedAtIsAnError(t *testing.T) {
	var c models.MachineIdentityCredential
	require.ErrorIs(t, assignCredentialTimes(&c, storedTime{}, storedTime{}, storedTime{}), errCredentialCreatedAtNull)
	now := time.Now()
	require.NoError(t, assignCredentialTimes(&c, storedTime{}, storedTime{Time: now, Valid: true}, storedTime{Time: now, Valid: true}))
	require.Nil(t, c.LastUsedAt)
	require.Equal(t, now, *c.ExpiresAt)
	require.Equal(t, now, c.CreatedAt)
}
