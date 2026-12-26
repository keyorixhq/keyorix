package config

import (
	"fmt"
	"time"
)

// SchemaFloorCheckIntervalSettingName is the YAML path of
// DatabaseConfig.SchemaFloorCheckInterval.
const SchemaFloorCheckIntervalSettingName = "storage.database.schema_floor_check_interval"

// DefaultSchemaFloorCheckInterval, MinSchemaFloorCheckInterval and
// MaxSchemaFloorCheckInterval are schema_floor_check_interval's default and
// bounds. Each check is one primary-key read per replica. The maximum keeps an
// old replica from serving for long after a newer one declared the schema
// unsafe for it: a larger value would be a quiet way to turn the check off.
const (
	DefaultSchemaFloorCheckInterval = 10 * time.Second
	MinSchemaFloorCheckInterval     = time.Second
	MaxSchemaFloorCheckInterval     = 5 * time.Minute
)

// EffectiveSchemaFloorCheckInterval returns the interval the running-server
// floor check uses: the default when unset, the configured duration when it
// parses and lies within the bounds, and an error otherwise (Validate refuses
// the config with it).
func (d *DatabaseConfig) EffectiveSchemaFloorCheckInterval() (time.Duration, error) {
	if d.SchemaFloorCheckInterval == "" {
		return DefaultSchemaFloorCheckInterval, nil
	}
	v, err := time.ParseDuration(d.SchemaFloorCheckInterval)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration (e.g. 10s): %w", SchemaFloorCheckIntervalSettingName, d.SchemaFloorCheckInterval, err)
	}
	if v < MinSchemaFloorCheckInterval || v > MaxSchemaFloorCheckInterval {
		return 0, fmt.Errorf("%s: %s is outside the allowed range %s to %s", SchemaFloorCheckIntervalSettingName, v,
			MinSchemaFloorCheckInterval, MaxSchemaFloorCheckInterval)
	}
	return v, nil
}
