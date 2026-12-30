// rotation_protocol.go — refuse a DEK rotation by an admin binary older than
// the database's servers (DEK-ROTATE-SAFETY-1 item 3, DEK-EPOCH-N1-ROTATION).
//
// A rotation run by a binary that predates part of the rotation protocol does
// that part wrong without knowing it. The case that happened: an N-1 admin
// image without the DEK epoch (#3337) sweeps every row to a new DEK but leaves
// dek.epoch naming the old one, so replicas holding the new key set refuse to
// start while replicas still holding the old key set start and write rows
// under the retired DEK.
//
// The database therefore records the newest rotation protocol any binary that
// served or rotated it implements: system_metadata[dekRotationProtocolKey], an
// integer only ever raised (every server start with encryption enabled on a
// local database, in StartDEKEpochGuard on PostgreSQL and SQLite alike, and
// every rotation's sweep transaction on any database). RotateDEKWithSweep
// refuses when the recorded protocol is newer than its own (or unreadable),
// before it writes a key file or a row; `admin restore` refuses the same way
// for its target (CheckRecordedRotationProtocol), before it changes anything.
//
// Bump dekRotationProtocol whenever a change to the rotation (sweep, fence,
// epoch, redo marker, key-file promotion) would be unsafe if an older binary
// rotated a database a newer one serves. The protocols so far:
//
//	1 (implicit, no marker): rotation without the DEK epoch (v0.96.x and older).
//	2: DEK epoch fence and compare-and-set (#3337), pre-commit decrypt check.
//	3: tls_ca swept (#5091, #5097): the private CA's issuer key is re-encrypted
//	   with the other rows. A protocol-2 binary skips it, wipes the old DEK and
//	   leaves the issuer key sealed under a DEK that no longer exists.
//	4: acme_cache swept (ADR-126 PR-11): the ACME account key and certificate
//	   keys are re-encrypted with the other rows. A protocol-3 binary skips
//	   them and wipes the DEK they are sealed under.
//	5: api_clients and api_tokens no longer swept (#2541, ADR-113): this
//	   release drops both tables at upgrade and refuses to rotate a database
//	   that still has them. A protocol-4 binary on a protocol-5 database would
//	   fail its sweep on the missing tables; the bump makes it refuse up front
//	   with the "older admin binary" message instead.
//
// Changing the set of swept tables (sweptModels) always needs a bump: an older
// binary would leave the new table's rows under the retired DEK. The table
// list each protocol sweeps is pinned in dekRotationSweptTables, and
// TestDEKRotationProtocol_SweptTablesPinned fails when sweptModels() no longer
// matches the entry for dekRotationProtocol.
//
// Not covered: binaries that predate this file never read the marker, so this
// cannot stop a v0.96.x (protocol 1) admin binary; for those the rule "never
// rotate with an older admin binary than the servers" is documented in
// docs/operator/key-rotation-runbook.md.
package encryption

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// dekRotationProtocolKey is the system_metadata key of the recorded rotation
// protocol. Not secret.
const dekRotationProtocolKey = "dek.rotation_protocol"

// dekRotationProtocol is the rotation protocol this binary implements. See the
// file comment before changing it.
const dekRotationProtocol = 5

// dekRotationSweptTables is, per rotation protocol, the set of tables its
// sweep re-encrypts (sorted). Add an entry when you bump dekRotationProtocol;
// never edit a released one.
var dekRotationSweptTables = map[int][]string{
	2: {"api_clients", "api_tokens", "dynamic_secret_configs", "dynamic_secret_leases", "mfa_secrets",
		"notification_channels", "password_resets", "secret_versions"},
	3: {"api_clients", "api_tokens", "dynamic_secret_configs", "dynamic_secret_leases", "mfa_secrets",
		"notification_channels", "password_resets", "secret_versions", "tls_ca"},
	4: {"acme_cache", "api_clients", "api_tokens", "dynamic_secret_configs", "dynamic_secret_leases", "mfa_secrets",
		"notification_channels", "password_resets", "secret_versions", "tls_ca"},
	5: {"acme_cache", "dynamic_secret_configs", "dynamic_secret_leases", "mfa_secrets",
		"notification_channels", "password_resets", "secret_versions", "tls_ca"},
}

// ErrRotationProtocolTooOld refuses a rotation by a binary whose rotation
// protocol is older than the one the database records.
var ErrRotationProtocolTooOld = errors.New("this binary's DEK rotation is older than the one this database's servers use")

// recordDEKRotationProtocol raises the recorded protocol to this binary's; it
// never lowers it (the comparison is in SQL, as in the schema epoch). A
// recorded value that is not an integer is refused, not replaced: SQLite casts
// it to 0 and the upsert below would overwrite it with this binary's protocol,
// erasing the value refuseNewerRotationProtocol fails closed on (#5295).
func recordDEKRotationProtocol(db *gorm.DB) error {
	var rows []models.SystemMetadata
	if err := db.Where("key = ?", dekRotationProtocolKey).Limit(1).Find(&rows).Error; err != nil {
		return fmt.Errorf("read the recorded DEK rotation protocol: %w", err)
	}
	if len(rows) > 0 {
		if _, err := strconv.Atoi(rows[0].Value); err != nil {
			return fmt.Errorf("%w: the recorded DEK rotation protocol (system_metadata[%q] = %q) is not an integer; refusing to "+
				"overwrite it rather than guess which protocol this database's servers use. Restore the value a server of "+
				"this deployment wrote, or the database from a backup", ErrRotationProtocolTooOld, dekRotationProtocolKey, rows[0].Value)
		}
	}
	keepHigher := gorm.Expr("CASE WHEN CAST(system_metadata.value AS INTEGER) >= CAST(excluded.value AS INTEGER) " +
		"THEN system_metadata.value ELSE excluded.value END")
	if err := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.Assignments(map[string]any{"value": keepHigher, "updated_at": time.Now().UTC()}),
	}).Create(&models.SystemMetadata{Key: dekRotationProtocolKey, Value: strconv.Itoa(dekRotationProtocol), UpdatedAt: time.Now().UTC()}).Error; err != nil {
		return fmt.Errorf("record DEK rotation protocol: %w", err)
	}
	return nil
}

// refuseNewerRotationProtocol fails when the database records a rotation
// protocol newer than this binary's, or one that does not parse (fail closed).
func refuseNewerRotationProtocol(db *gorm.DB) error {
	var rows []models.SystemMetadata
	if err := db.Where("key = ?", dekRotationProtocolKey).Limit(1).Find(&rows).Error; err != nil {
		return fmt.Errorf("read the recorded DEK rotation protocol: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	return CheckRecordedRotationProtocol(rows[0].Value, "rotate", "admin encryption rotate")
}

// DEKRotationProtocolKey is the system_metadata key of the recorded rotation
// protocol, for callers that read it without a gorm handle (admin restore).
const DEKRotationProtocolKey = dekRotationProtocolKey

// CheckRecordedRotationProtocol is refuseNewerRotationProtocol's comparison
// for a recorded value the caller read itself (admin restore reads its target
// through database/sql). verb is what is refused ("rotate", "restore over
// it"), command the command to run with the servers' version instead. A
// database without the marker is not passed here.
func CheckRecordedRotationProtocol(recordedValue, verb, command string) error {
	recorded, err := strconv.Atoi(recordedValue)
	if err != nil {
		return fmt.Errorf("%w: the recorded DEK rotation protocol %q is not an integer; refusing to %s rather than guess", ErrRotationProtocolTooOld, recordedValue, verb)
	}
	if recorded > dekRotationProtocol {
		return fmt.Errorf("%w: this database records DEK rotation protocol %d (written by a newer Keyorix server or admin command), this binary implements %d. "+
			"Refusing to %s: this binary could leave the database in a state the newer servers refuse or misread. Run `%s` with the same version as the servers, never an older admin image",
			ErrRotationProtocolTooOld, recorded, dekRotationProtocol, verb, command)
	}
	return nil
}
