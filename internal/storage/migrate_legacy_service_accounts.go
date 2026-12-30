package storage

// migrateDatabase step that removes the retired service-account tables
// api_clients and api_tokens (#2541 stage 2, ADR-113). Called from
// migrateDatabase (factory.go) right after the schema-epoch check, before any
// other step, so a refusal leaves the database exactly as it was.

import (
	"fmt"

	"gorm.io/gorm"
)

// legacyServiceAccountsEmptyMarkerKey is the system_metadata key the stage-1 gate
// (removed with the tables) wrote when both tables were empty. The drop step
// deletes the row: it describes tables that no longer exist. Backup restore keeps
// skipping it (internal/backupfmt/loader.go), since archives made by a release
// that carried the gate still contain it.
// #nosec G101 -- metadata key name, not a credential.
const legacyServiceAccountsEmptyMarkerKey = "service_accounts_purge_v1"

// legacyServiceAccountTables are the two retired tables, children first so a
// database with a foreign key from api_tokens to api_clients drops cleanly.
var legacyServiceAccountTables = []string{"api_tokens", "api_clients"}

// LegacyServiceAccountRowsError is the drop step's refusal: at least one of the
// retired tables still holds rows. Nothing was changed. server/boot_exit.go
// marks it exit 78 (operator action required).
type LegacyServiceAccountRowsError struct {
	APIClients, APITokens int64
}

func (e *LegacyServiceAccountRowsError) Error() string {
	return fmt.Sprintf("refusing to upgrade: the retired service-account tables still hold rows "+
		"(api_clients: %d rows, api_tokens: %d rows). This release removes both tables (#2541, ADR-113). "+
		"No authentication path has accepted these credentials since v0.87.0, but the rows hold hashed and "+
		"encrypted secrets, so they are not dropped without your say. Nothing was changed. "+
		"Take a backup with the previous release, then delete the rows on the database "+
		"(DELETE FROM api_tokens; DELETE FROM api_clients;) and start this release again",
		e.APIClients, e.APITokens)
}

// legacyServiceAccountsDropHook, when set by a test, runs after each table is
// dropped inside the drop transaction; an error aborts it there.
var legacyServiceAccountsDropHook func(table string) error

// dropLegacyServiceAccountTables drops api_tokens and api_clients when both are
// empty and refuses (LegacyServiceAccountRowsError, nothing changed) when either
// holds a row.
//
// Why refuse rather than drop with an audit record: a migration that destroys
// data in this repo refuses and leaves every row in place until the operator acts
// (normalize_backfill.go's FoldCollisionError, the schema-epoch refusals). The
// database is the only copy of these rows, and an audit record of a drop would
// not bring back what was dropped. The cost is one manual DELETE on an install
// that still holds dead credentials; no release since v0.87.0 writes to either
// table (#552), so only a database that ran v0.86.0 or older, or a restore of
// such an archive into a pre-#2541 binary, can hold one.
//
// Existence is read here, before any other migration step has created a table,
// so tableExists cannot return the spurious false Postgres can give after a
// create in the same migration (INV-STORAGE-migration-existence-snapshot-before-create).
// Count, drops and marker deletion run in one transaction: an interrupted run
// leaves both tables as they were, and the next run starts over. A database
// without either table (a fresh install, or one this step already ran on) only
// loses the stale marker row, if any, so a second run is a no-op.
func dropLegacyServiceAccountTables(db *gorm.DB) error {
	var present []string
	for _, t := range legacyServiceAccountTables {
		if tableExists(db, t) {
			present = append(present, t)
		}
	}
	markerTable := tableExists(db, "system_metadata")
	if len(present) == 0 && !markerTable {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		counts := make(map[string]int64, len(present))
		for _, t := range present {
			var n int64
			if err := tx.Table(t).Count(&n).Error; err != nil {
				return fmt.Errorf("count rows in retired table %s: %w", t, err)
			}
			counts[t] = n
		}
		if counts["api_clients"] > 0 || counts["api_tokens"] > 0 {
			return &LegacyServiceAccountRowsError{APIClients: counts["api_clients"], APITokens: counts["api_tokens"]}
		}
		for _, t := range present {
			if err := tx.Exec("DROP TABLE " + t).Error; err != nil {
				return fmt.Errorf("drop retired table %s: %w", t, err)
			}
			if legacyServiceAccountsDropHook != nil {
				if err := legacyServiceAccountsDropHook(t); err != nil {
					return err
				}
			}
		}
		if markerTable {
			if err := tx.Exec("DELETE FROM system_metadata WHERE key = ?", legacyServiceAccountsEmptyMarkerKey).Error; err != nil {
				return fmt.Errorf("delete %s marker: %w", legacyServiceAccountsEmptyMarkerKey, err)
			}
		}
		return nil
	})
}
