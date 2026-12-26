package storage

// Run-time half of ADR-101 (amendment 2026-12-25, "A running server re-reads
// the floor"): checkSchemaEpoch refuses to START a binary below the recorded
// compatibility floor; CheckRunningSchemaFloor lets a server that is already
// running find out that a newer binary has since raised the floor above it.

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"gorm.io/gorm"
)

// SchemaFloorRaisedError reports that the database's recorded compatibility
// floor (system_metadata key schema_min_compatible_epoch) is above this
// binary's schema epoch, or is not a value any binary writes. A server that
// gets it must stop: a restart of the same binary is refused by
// checkSchemaEpoch for the same reason.
type SchemaFloorRaisedError struct {
	// Raw is the stored floor value as read.
	Raw string
	// Floor is Raw parsed; 0 when Corrupt.
	Floor int
	// BinaryEpoch is the schema epoch the check was made for.
	BinaryEpoch int
	// RecordedAt is when the floor row was last written.
	RecordedAt time.Time
	// Corrupt is true when Raw is not an integer, or is below 1.
	Corrupt bool
}

func (e *SchemaFloorRaisedError) Error() string {
	if e.Corrupt {
		return fmt.Sprintf("stored minimum compatible schema epoch %q is not a value any version of Keyorix writes "+
			"(recorded at %s); this binary (schema epoch %d) cannot tell whether it is still allowed to run against this "+
			"database, and a restart would be refused (ADR-101)",
			e.Raw, e.RecordedAt.UTC().Format(time.RFC3339), e.BinaryEpoch)
	}
	return fmt.Sprintf("database now declares a minimum compatible schema epoch of %d (recorded at %s), above this "+
		"binary's schema epoch %d: a newer Keyorix version has migrated this database and declared it unsafe for "+
		"binaries this old (ADR-101)", e.Floor, e.RecordedAt.UTC().Format(time.RFC3339), e.BinaryEpoch)
}

// CheckRunningSchemaFloor re-reads the compatibility floor for a server that is
// already running with this binary's currentSchemaEpoch. It returns:
//   - nil when no floor is recorded or the floor is at or below this binary's
//     epoch;
//   - a *SchemaFloorRaisedError when the floor is above it, or is corrupt
//     (not an integer, or below 1: checkSchemaEpoch refuses both at start);
//   - any other error when the floor could not be read (connection lost,
//     timeout, lock): the caller must treat that as "unknown", not as "raised".
//
// One read of one primary-key row; it writes nothing. Only the floor is
// re-checked, not schema_epoch: recordSchemaEpoch writes both keys in one
// statement, so a newer epoch without a floor is never produced by a binary
// that knows ADR-101.
func CheckRunningSchemaFloor(ctx context.Context, db *gorm.DB) error {
	return checkRunningSchemaFloorFor(ctx, db, currentSchemaEpoch)
}

func checkRunningSchemaFloorFor(ctx context.Context, db *gorm.DB, binaryEpoch int) error {
	row, found, err := readSchemaMetadata(db.WithContext(ctx), schemaMinCompatibleEpochMetadataKey)
	if err != nil {
		return fmt.Errorf("could not read the schema compatibility floor: %w", err)
	}
	if !found {
		return nil
	}
	floor, perr := strconv.Atoi(row.Value)
	if perr != nil || floor < 1 {
		return &SchemaFloorRaisedError{Raw: row.Value, BinaryEpoch: binaryEpoch, RecordedAt: row.UpdatedAt, Corrupt: true}
	}
	if floor > binaryEpoch {
		return &SchemaFloorRaisedError{Raw: row.Value, Floor: floor, BinaryEpoch: binaryEpoch, RecordedAt: row.UpdatedAt}
	}
	return nil
}
