package storage

import (
	"fmt"
	"strconv"

	"gorm.io/gorm"
)

// RefuseSchemaNewerThanBinary refuses, read-only, when db records a schema
// epoch above this binary's (ADR-097). what names the command in the error.
//
// It is stricter than checkSchemaEpoch on purpose: the ADR-101 floor lets an
// older binary SERVE a newer schema, but a command that copies the database
// table by table from this binary's model registry (`admin backup`) would
// silently leave out every table the newer schema added, and the restore of
// that archive reports success. No recorded epoch (fresh install, or a
// database that predates the guard) passes; a recorded epoch that is not a
// number refuses (fail closed, as checkSchemaEpoch).
func RefuseSchemaNewerThanBinary(db *gorm.DB, what string) error {
	exists, err := tableExistsErr(db, "system_metadata")
	if err != nil {
		return fmt.Errorf("%s: look for the schema epoch table: %w", what, err)
	}
	if !exists {
		return nil
	}
	m, found, err := readSchemaMetadata(db, schemaEpochMetadataKey)
	if err != nil {
		return fmt.Errorf("%s: read schema epoch: %w", what, err)
	}
	if !found {
		return nil
	}
	recorded, err := strconv.Atoi(m.Value)
	if err != nil {
		return fmt.Errorf("%s: stored schema epoch %q is not a valid integer", what, m.Value)
	}
	if recorded > currentSchemaEpoch {
		return fmt.Errorf("%s refused: the database records schema epoch %d, newer than this binary's %d, so it may "+
			"hold tables this binary does not know and would leave out. Run it with the binary that migrated the "+
			"database (the newer release)", what, recorded, currentSchemaEpoch)
	}
	return nil
}
