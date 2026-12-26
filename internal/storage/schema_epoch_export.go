package storage

import (
	"errors"
	"fmt"
	"strconv"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CheckSchemaEpochAtStart runs, read-only, the schema epoch and ADR-101
// compatibility-floor check the server runs on every start, before it migrates
// anything, and returns the error the server's start-up reports for a refusal
// (same text, by construction: it is the wrapper migrateError applies to
// migrateDatabase's refusal). It reads system_metadata and writes nothing.
// `keyorix-server admin validate` uses it so it cannot pass a database the
// server refuses to start on.
func CheckSchemaEpochAtStart(db *gorm.DB) error {
	if err := checkSchemaEpoch(db); err != nil {
		return migrateError(&schemaCheckRefusal{err: err})
	}
	return nil
}

// InspectMigrationState reports, read-only, whether db's schema is up to
// date with this binary (upToDate) and a human-readable detail. It is the
// read-only counterpart to migrateDatabase for `keyorix-server admin
// diagnose`: migrateDatabase's individual ALTER-gated-on-column-existence
// steps have no single formal "migration version" beyond schema_epoch, so
// "behind" here means exactly what migrateDatabase itself would find
// changed to apply -- not a stronger claim about which specific columns are
// missing. Returns a non-nil error only when the check ITSELF cannot be
// answered (this binary is older than the database, or the recorded epoch
// is corrupt) -- a database that is simply behind and needs `admin migrate`
// is reported via upToDate=false, not an error, since that is the expected
// state of a freshly-initialized or not-yet-upgraded database, not a
// failure of the check.
func InspectMigrationState(db *gorm.DB) (upToDate bool, detail string, err error) {
	if err := checkSchemaEpoch(db); err != nil {
		return false, "", err
	}
	metaExists, merr := tableExistsErr(db, "system_metadata")
	if merr != nil {
		return false, "", fmt.Errorf("failed to look for the schema epoch table: %w", merr)
	}
	if !metaExists {
		usersExist, uerr := tableExistsErr(db, "users")
		if uerr != nil {
			return false, "", fmt.Errorf("failed to look for the users table: %w", uerr)
		}
		if !usersExist {
			return false, "database has no tables yet -- run `keyorix-server admin migrate` to create the schema", nil
		}
		return false, "database predates schema-epoch tracking -- migrations are pending; run `keyorix-server admin migrate`", nil
	}
	var m models.SystemMetadata
	dberr := db.Where("key = ?", schemaEpochMetadataKey).Take(&m).Error
	if dberr != nil {
		if errors.Is(dberr, gorm.ErrRecordNotFound) {
			return false, "schema epoch not recorded yet -- migrations are pending; run `keyorix-server admin migrate`", nil
		}
		return false, "", fmt.Errorf("failed to read schema epoch: %w", dberr)
	}
	dbEpoch, perr := strconv.Atoi(m.Value)
	if perr != nil {
		return false, "", fmt.Errorf("stored schema epoch %q is not a valid integer", m.Value)
	}
	if dbEpoch < currentSchemaEpoch {
		return false, fmt.Sprintf("database schema epoch %d is behind this binary's %d -- migrations are pending; run `keyorix-server admin migrate`", dbEpoch, currentSchemaEpoch), nil
	}
	if dbEpoch > currentSchemaEpoch {
		// checkSchemaEpoch above already let this through, which it only does
		// when a recorded ADR-101 compatibility floor covers this binary.
		return true, fmt.Sprintf("database schema epoch %d is newer than this binary's %d, but its recorded minimum "+
			"compatible schema epoch covers this binary (ADR-101) -- no migrations pending for this binary", dbEpoch, currentSchemaEpoch), nil
	}
	return true, fmt.Sprintf("database schema epoch %d matches this binary", dbEpoch), nil
}
