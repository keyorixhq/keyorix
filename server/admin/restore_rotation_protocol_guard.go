// restore_rotation_protocol_guard.go: `admin restore` refuses a target whose
// database records a DEK rotation protocol newer than this binary's
// (KEY-ROTATION-TAILS-NOV-1 item 3, internal/encryption/rotation_protocol.go).
//
// Every server start with encryption enabled on a local database records the
// protocol it implements (PostgreSQL and SQLite). A restore by an older admin binary over that target replaces key
// files and rows with a binary that predates part of the protocol the
// deployment's servers rely on, the same hazard `admin encryption rotate`
// already refuses. The check runs with the other target refusals, before the
// archive is extracted and before any key file is staged. A target without a
// database, without system_metadata or without the marker passes.
package admin

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

func refuseNewerRotationProtocolAtRestoreTarget(cfg *config.Config, dbPath string) error {
	return refuseNewerRecordedRotationProtocol(cfg, dbPath, "restore over it", "admin restore")
}

// refuseNewerRecordedRotationProtocol reads cfg's recorded DEK rotation
// protocol read-only and refuses (encryption.CheckRecordedRotationProtocol)
// when it is newer than this binary's. `admin encryption rotate` and
// `auth-encryption rotate` run it before their audit-first write (#4720):
// RotateDEKWithSweep refuses the same case itself, but only after the command
// would have written its audit rows, and an older admin binary must leave such
// a database unchanged (INV-ENCRYPTION-rotation-protocol-never-older).
func refuseNewerRecordedRotationProtocol(cfg *config.Config, dbPath, verb, command string) error {
	isPG := isPostgresStorage(cfg)
	var db *sql.DB
	if isPG {
		var err error
		if db, err = postgresOpenSQL(cfg); err != nil {
			return fmt.Errorf("read the database's DEK rotation protocol (nothing was changed): %w", err)
		}
	} else {
		info, err := os.Stat(dbPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("stat %q: %w", dbPath, err)
		}
		if info.Size() == 0 {
			return nil
		}
		if db, err = openExistingSQLiteReadOnly(dbPath); err != nil {
			return err
		}
	}
	defer db.Close() //nolint:errcheck

	existsQ := "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'system_metadata'"
	valueQ := "SELECT value FROM system_metadata WHERE key = ?"
	if isPG {
		existsQ = "SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'system_metadata'"
		valueQ = "SELECT value FROM system_metadata WHERE key = $1"
	}
	var one int
	if err := db.QueryRow(existsQ).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read the database's DEK rotation protocol (nothing was changed): %w", err)
	}
	var value string
	if err := db.QueryRow(valueQ, encryption.DEKRotationProtocolKey).Scan(&value); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read the database's DEK rotation protocol (nothing was changed): %w", err)
	}
	if err := encryption.CheckRecordedRotationProtocol(value, verb, command); err != nil {
		return fmt.Errorf("%w (nothing was changed)", err)
	}
	return nil
}

// refuseNewerRotationProtocolInArchive is the same refusal for the archive
// itself (#5295): its signed system_metadata records the protocol of the
// servers that wrote it, and restoring it with an older binary installs rows
// and key files that binary would rotate wrong, exactly as restoring over a
// newer target would. An archive without the marker (written before it
// existed) passes; one that does not parse is refused. Run after the manifest
// signature is verified, so the value read is the one that was backed up.
func refuseNewerRotationProtocolInArchive(stagingDir string, manifest backupfmt.Manifest) error {
	value, found, err := stagedSystemMetadataValue(stagingDir, manifest, encryption.DEKRotationProtocolKey)
	if err != nil {
		return fmt.Errorf("read the backup archive's DEK rotation protocol (nothing was changed): %w", err)
	}
	if !found {
		return nil
	}
	if err := encryption.CheckRecordedRotationProtocol(value, "restore it", "admin restore"); err != nil {
		return fmt.Errorf("the backup archive's database: %w (nothing was changed)", err)
	}
	return nil
}

// stagedSystemMetadataValue reads one key from the archive's staged
// system_metadata table file. found is false when the archive has no such
// table or row.
func stagedSystemMetadataValue(stagingDir string, manifest backupfmt.Manifest, key string) (value string, found bool, err error) {
	var tarName string
	for _, te := range manifest.Tables {
		if te.Name == "system_metadata" {
			tarName = te.TarName
			break
		}
	}
	if tarName == "" {
		return "", false, nil
	}
	path, err := backupfmt.StagedPath(stagingDir, tarName)
	if err != nil {
		return "", false, err
	}
	f, err := secretenv.OpenRegularNamed("staged system_metadata file", path)
	if err != nil {
		return "", false, fmt.Errorf("open staged system_metadata file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<30)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var row struct {
			Key   string
			Value string
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return "", false, fmt.Errorf("decode staged system_metadata row: %w", err)
		}
		if row.Key == key {
			return row.Value, true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, fmt.Errorf("read staged system_metadata file: %w", err)
	}
	return "", false, nil
}
