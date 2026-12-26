package core

import (
	"context"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// RetentionNow is the instant a retention purge measures its cutoff from: the
// database's clock on PostgreSQL, so that every replica purges against one
// clock and a replica whose clock runs ahead cannot delete rows that are still
// inside the retention window (FABLE-INFOSEC-HA-1 F2, decision D4); the host
// clock on SQLite, where the database runs on this host. An unreadable database
// clock is an error: the purge does not run on the host clock instead.
func (c *KeyorixCore) RetentionNow(ctx context.Context) (time.Time, error) {
	return c.retentionNowFrom(ctx, c.storage)
}

// retentionHostClock is this host's clock; a variable so a test can put the
// host (and with it the core clock) ahead of the database, as on a replica
// whose clock has drifted.
var retentionHostClock = time.Now

func (c *KeyorixCore) retentionNowFrom(ctx context.Context, st storage.Storage) (time.Time, error) {
	now, ok, err := st.DatabaseNow(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to read the database clock for the retention cutoff: %w", err)
	}
	if !ok {
		return c.now(), nil
	}
	// The core clock is the host clock in production, so the shift is zero and
	// the database clock decides. Only a test sets the core clock apart from
	// the host's (a frozen instant); that instant is kept, carried onto the
	// database clock. A drifted host moves both clocks together, so its drift
	// never reaches the cutoff.
	return now.Add(c.now().Sub(retentionHostClock())), nil
}
