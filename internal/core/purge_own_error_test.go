// purge_own_error_test.go — #4969: a failing soft-delete purge step reports its OWN
// error, never ErrMutationAuditUnavailable. The failure is a real statement error
// (purgeBackends: a BEFORE DELETE trigger), so on PostgreSQL it would abort the
// shared transaction and turn its commit into a rollback if the step were not in a
// nested transaction of its own.
package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestPurgeExpiredSoftDeletes_FailingStepSurfacesItsOwnError(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	for _, be := range purgeBackends() {
		t.Run(be.name, func(t *testing.T) {
			t.Parallel()
			db := be.open(t)
			c := NewKeyorixCore(store.NewLocalStorage(db))
			now := time.Now().UTC()
			seedExpiredOfEveryType(t, db, now.AddDate(0, 0, -60))
			be.failDelete(t, db, "environments")

			_, err := c.PurgeExpiredSoftDeletes(context.Background(), now.AddDate(0, 0, -30))

			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrMutationAuditUnavailable, "the purge itself committed with its audit row; a step failure is not an audit failure")
			assert.Contains(t, err.Error(), "forced environments delete failure", "the failing step's own error is what the caller sees")
		})
	}
}
