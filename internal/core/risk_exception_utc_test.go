package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// OCT-2 P11: CreateRiskException stamped created_at with c.now() as it came, so a host whose clock
// carries a non-UTC zone (the production clock is time.Now) stored "+0900" text next to the UTC
// text of every other column. The core clock stays as it is; the write converts to UTC.
func TestCreateRiskExceptionStoresCreatedAtAsUTC(t *testing.T) {
	forEachUTCDialect(t, func(t *testing.T, d utcDialect) {
		setNonUTCHostZone(t)
		db := d.open(t, &models.RiskException{}, &models.AuditEvent{})
		c := &KeyorixCore{storage: store.NewLocalStorage(db), now: hostClock()}

		e, err := c.CreateRiskException(context.Background(), 1, false, "accept dormant access", "other", "",
			"temporary during cutover", utcWritesInstant.Add(30*24*time.Hour).In(time.Local))
		require.NoError(t, err)

		d.requireStored(t, db, "risk_exceptions", "created_at", utcWritesInstant, "id = ?", e.ID)
		d.requireStored(t, db, "risk_exceptions", "expires_at", utcWritesInstant.Add(30*24*time.Hour), "id = ?", e.ID)
	})
}
