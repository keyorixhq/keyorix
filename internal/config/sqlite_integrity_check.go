package config

import (
	"fmt"
	"time"
)

// SQLiteIntegrityCheckIntervalSettingName is the YAML path of
// DatabaseConfig.IntegrityCheckInterval.
const SQLiteIntegrityCheckIntervalSettingName = "storage.database.integrity_check_interval"

// DefaultSQLiteIntegrityCheckInterval is how often a running server checks its
// SQLite file when the setting is empty: weekly, the same cadence as the full
// audit-chain re-walk. MinSQLiteIntegrityCheckInterval keeps a typo such as
// "1m" from re-reading the whole file every minute. There is no maximum: 0
// turns the check off openly, so a large value is not a hidden off switch.
const (
	DefaultSQLiteIntegrityCheckInterval = 7 * 24 * time.Hour
	MinSQLiteIntegrityCheckInterval     = time.Hour
)

// EffectiveSQLiteIntegrityCheckInterval returns the interval of the periodic
// SQLite integrity check: the default when unset, 0 (off) for "0", the
// configured duration when it parses and is at least the minimum, and an
// error otherwise (Validate refuses the config with it). It applies to the
// SQLite backend only.
func (d *DatabaseConfig) EffectiveSQLiteIntegrityCheckInterval() (time.Duration, error) {
	if d.IntegrityCheckInterval == "" {
		return DefaultSQLiteIntegrityCheckInterval, nil
	}
	v, err := time.ParseDuration(d.IntegrityCheckInterval)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration (e.g. 168h, or 0 to turn the check off): %w", SQLiteIntegrityCheckIntervalSettingName, d.IntegrityCheckInterval, err)
	}
	if v == 0 {
		return 0, nil
	}
	if v < MinSQLiteIntegrityCheckInterval {
		return 0, fmt.Errorf("%s: %s is below the minimum %s (0 turns the check off)", SQLiteIntegrityCheckIntervalSettingName, v, MinSQLiteIntegrityCheckInterval)
	}
	return v, nil
}
