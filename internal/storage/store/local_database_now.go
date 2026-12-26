package store

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// DatabaseNow implements storage.RetentionStore: the PostgreSQL server's clock
// (inside a transaction, its start time), or ok=false on SQLite. See the
// interface for why retention cutoffs take it.
func (ls *LocalStorage) DatabaseNow(ctx context.Context) (time.Time, bool, error) {
	return databaseNow(ls.db.WithContext(ctx))
}

// hostClock is the clock a purge uses when the database has none of its own
// (SQLite). A variable so a test can move it and show that PostgreSQL ignores it.
var hostClock = time.Now

func databaseNow(db *gorm.DB) (time.Time, bool, error) {
	if db.Dialector.Name() != "postgres" {
		return time.Time{}, false, nil
	}
	var now time.Time
	if err := db.Raw("SELECT now()").Row().Scan(&now); err != nil {
		return time.Time{}, false, fmt.Errorf("read the database clock: %w", err)
	}
	return now.UTC(), true, nil
}
