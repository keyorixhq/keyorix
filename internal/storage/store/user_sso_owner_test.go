package store

// INFOSEC-SSO-BINDING-1: GetUserBySSOOwner and SetUserSSOOwnerIfMatches, the
// storage half of "the SSO subject is the identity". The bind and the unlink in
// core both rely on the compare-and-set writing nothing unless all three fields
// still hold what the caller read, and never touching a deleted row.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestGetUserBySSOOwner(t *testing.T) {
	for _, backend := range principalPermBackends(t) {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			ls, _ := newPrincipalPermStorage(t, backend)
			w := ppWorld{t: t, ls: ls}
			id := w.user()
			sub := w.name("sub")
			ok, err := ls.SetUserSSOOwnerIfMatches(ctx, id, storage.SSOOwnerBinding{},
				storage.SSOOwnerBinding{Provider: "okta", Subject: sub}, time.Now())
			require.NoError(t, err)
			require.True(t, ok)

			u, err := ls.GetUserBySSOOwner(ctx, "okta", sub)
			require.NoError(t, err)
			require.Equal(t, id, u.ID)

			for _, c := range []struct{ provider, subject string }{
				{"entra", sub}, {"okta", sub + "-other"}, {"okta", ""}, {"", sub}, {"", ""},
			} {
				_, err := ls.GetUserBySSOOwner(ctx, c.provider, c.subject)
				require.True(t, errors.Is(err, storage.ErrUserNotFound), "(%q,%q): got %v", c.provider, c.subject, err)
			}

			require.NoError(t, ls.db.Model(&models.User{}).Where("id = ?", id).Update("deleted_at", time.Now().UTC()).Error)
			_, err = ls.GetUserBySSOOwner(ctx, "okta", sub)
			require.True(t, errors.Is(err, storage.ErrUserNotFound), "a deleted account is never returned, got %v", err)
		})
	}
}

func TestSetUserSSOOwnerIfMatches_ComparesAllThreeFields(t *testing.T) {
	for _, backend := range principalPermBackends(t) {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			ls, _ := newPrincipalPermStorage(t, backend)
			w := ppWorld{t: t, ls: ls}
			id := w.user()
			scim := w.name("00u")
			require.NoError(t, ls.db.Model(&models.User{}).Where("id = ?", id).Update("external_id", scim).Error)
			read := storage.SSOOwnerBinding{ExternalID: scim}
			bound := storage.SSOOwnerBinding{Provider: "okta", Subject: w.name("sub"), ExternalID: scim}

			for name, stale := range map[string]storage.SSOOwnerBinding{
				"external_id":  {ExternalID: scim + "-x"},
				"sso_provider": {Provider: "entra", ExternalID: scim},
				"sso_subject":  {Subject: "s", ExternalID: scim},
			} {
				ok, err := ls.SetUserSSOOwnerIfMatches(ctx, id, stale, bound, time.Now())
				require.NoError(t, err)
				require.False(t, ok, "a stale %s must match nothing", name)
				requireSSOOwner(t, ls, id, read)
			}

			ok, err := ls.SetUserSSOOwnerIfMatches(ctx, id, read, bound, time.Now())
			require.NoError(t, err)
			require.True(t, ok)
			requireSSOOwner(t, ls, id, bound)

			ok, err = ls.SetUserSSOOwnerIfMatches(ctx, id, read, storage.SSOOwnerBinding{Provider: "entra", Subject: "x", ExternalID: scim}, time.Now())
			require.NoError(t, err)
			require.False(t, ok, "a second bind from the pre-bind read must lose")
			requireSSOOwner(t, ls, id, bound)

			// The unlink: back to the pre-bind state, the SCIM externalId kept.
			ok, err = ls.SetUserSSOOwnerIfMatches(ctx, id, bound, read, time.Now())
			require.NoError(t, err)
			require.True(t, ok)
			requireSSOOwner(t, ls, id, read)

			require.NoError(t, ls.db.Model(&models.User{}).Where("id = ?", id).Update("deleted_at", time.Now().UTC()).Error)
			ok, err = ls.SetUserSSOOwnerIfMatches(ctx, id, read, bound, time.Now())
			require.NoError(t, err)
			require.False(t, ok, "a deleted account is never bound")
			var deletedAt *time.Time
			require.NoError(t, ls.db.Unscoped().Model(&models.User{}).Where("id = ?", id).Select("deleted_at").Scan(&deletedAt).Error)
			require.NotNil(t, deletedAt, "nor resurrected")
		})
	}
}

func TestSetUserSSOOwnerIfMatches_StoresUpdatedAtInUTCForAnyCallerZone(t *testing.T) {
	eachCallerZone(t, func(t *testing.T, w ppWorld, at time.Time) {
		ctx := context.Background()
		id := w.user()
		ok, err := w.ls.SetUserSSOOwnerIfMatches(ctx, id, storage.SSOOwnerBinding{},
			storage.SSOOwnerBinding{Provider: "okta", Subject: w.name("sub")}, at)
		require.NoError(t, err)
		require.True(t, ok)
		requireStoredUTC(w, "users", "updated_at", id, at)
		_, err = w.ls.GetUser(ctx, id)
		require.NoError(t, err, "the row must scan back")
	})
}

func requireSSOOwner(t *testing.T, ls *LocalStorage, id uint, want storage.SSOOwnerBinding) {
	t.Helper()
	u, err := ls.GetUser(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, want, storage.SSOOwnerBinding{Provider: u.SSOProvider, Subject: u.SSOSubject, ExternalID: u.ExternalID})
}
