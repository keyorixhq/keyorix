// kek_epoch.go — the KEK side of the cross-replica key fence (#4992).
//
// The DEK epoch (dek_epoch.go) refuses a server whose DEK is not the database's.
// `admin encryption rotate-kek` and `migrate-provider` change the KEK but keep
// the DEK, so that fence passes for a replica still holding the pre-change key
// files and passphrase. The audit-checkpoint key is KEK-derived, so such a
// replica signs its first checkpoint and the audit verification state under the
// OLD audit key, and every replica on the new key set then reads `audit verify`
// as BROKEN (a sticky "other key epoch" discontinuity).
//
// The database therefore also records which KEK it is under: the KEK epoch,
// system_metadata[kekEpochKey] = deriveKEKEpoch(KEK), an HKDF output under its
// own info label (not key material, and nothing about the KEK or the other
// KEK-derived keys can be computed from it).
//
//   - Key change (PrepareKEKEpochChange / CommitKEKEpochChange): before any key
//     file is written the command refuses when this host's KEK is not the
//     database's, and records the new epoch as kekEpochNextKey; once the new key
//     files are committed (and, for migrate-provider, verified) it swaps the
//     epoch to the new value and drops the next row in one transaction. Both run
//     under the command's exclusive database-presence lock and key lock.
//   - Server start-up (StartDEKEpochGuard -> verifyOrSeedKEKEpoch, SQLite and
//     PostgreSQL): refuse unless the epoch is this server's own. An absent epoch
//     (first boot, or the first boot after upgrading) is seeded, never refused.
//     An epoch behind a next row naming this server's KEK is a key change whose
//     last database step was lost (a crash after the key files committed): this
//     server holds the new KEK, so it completes the swap.
//   - Other key writers and `admin backup` (CheckKEKEpoch, both dialects): the
//     same acceptance rule, read-only, before they write a key file, a row or
//     an archive.
//   - Runtime (dekEpochWatch.poll, PostgreSQL): the DEK epoch's watcher reads
//     this row too and fences encrypted writes, with the DEK fence's error, when
//     it moves away from this server's KEK.
//
// What this does not cover (stated): a server on the old key files that starts
// in the window between the key files committing and the epoch swap (only a
// crash of the command in between opens it, and a server on the new key set
// closes it at its start). A running replica fenced at runtime is kept from
// encrypting, not from its audit checkpoint ticks; that needs a key change next
// to a live replica, which the exclusive presence lock refuses (and --force
// cannot override under key_dir_lock: database).
package encryption

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"golang.org/x/crypto/hkdf"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// kekEpochKey is the system_metadata key holding the KEK epoch. Not secret.
const kekEpochKey = "kek.epoch"

// KEKEpochMetadataKey is kekEpochKey for callers outside the package.
const KEKEpochMetadataKey = kekEpochKey

// kekEpochNextKey holds the epoch a prepared key change moves to, until the
// change's last database step swaps it into kekEpochKey.
const kekEpochNextKey = "kek.epoch.next"

// kekEpochInfo domain-separates the KEK epoch from every other KEK-derived
// value (HKDF info). Bump the suffix only if the derivation changes.
const kekEpochInfo = "keyorix-kek-epoch-v1"

// ErrKEKEpochMismatch means this server's KEK is not the KEK the database
// moved to at its last key change.
var ErrKEKEpochMismatch = errors.New("this server's KEK is not the KEK the database is under")

// deriveKEKEpoch returns the KEK epoch of kek: "kep-" and 16 HKDF-SHA256 bytes
// in hex. Deterministic, so every replica holding the same KEK derives it.
func deriveKEKEpoch(kek []byte) (string, error) {
	if err := auditverify.CheckKEKLen("KEK epoch", kek); err != nil {
		return "", err
	}
	b := make([]byte, 16)
	if _, err := io.ReadFull(hkdf.New(sha256.New, kek, nil, []byte(kekEpochInfo)), b); err != nil {
		return "", fmt.Errorf("derive KEK epoch: %w", err)
	}
	return "kep-" + hex.EncodeToString(b), nil
}

// KEKEpoch returns this initialized service's KEK epoch.
func (s *Service) KEKEpoch() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.initialized {
		return "", fmt.Errorf("KEK epoch: encryption service not initialized")
	}
	e := s.keyManager.published().kekEpoch
	if e == "" {
		return "", fmt.Errorf("KEK epoch: not derived")
	}
	return e, nil
}

// kekEpochTableSeeded reports whether db can hold a KEK epoch at all: false
// with no error for no database (remote storage) or a database without the
// system_metadata table (never served: nothing to fence, the first server
// start seeds the epoch). A failed check is an error, never "no table": gorm's
// HasTable discards the query error, so an unreadable database read as
// "nothing seeded" and every caller passed with nothing read or written (#5095).
func kekEpochTableSeeded(db *gorm.DB) (bool, error) {
	if db == nil {
		return false, nil
	}
	ok, err := tableprobe.Exists(db, &models.SystemMetadata{})
	if err != nil {
		return false, fmt.Errorf("KEK epoch: %w", err)
	}
	return ok, nil
}

// readMetadata returns the value of key, found=false when there is none.
func readMetadata(db *gorm.DB, key string) (string, bool, error) {
	var rows []models.SystemMetadata
	if err := db.Where("key = ?", key).Limit(1).Find(&rows).Error; err != nil {
		return "", false, fmt.Errorf("read %s: %w", key, err)
	}
	if len(rows) == 0 {
		return "", false, nil
	}
	return rows[0].Value, true, nil
}

func upsertMetadata(db *gorm.DB, key, value string) error {
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
	}).Create(&models.SystemMetadata{Key: key, Value: value, UpdatedAt: time.Now().UTC()}).Error
}

// kekEpochMismatchError is the start-up refusal. It names the cause and the fix.
func kekEpochMismatchError(dbEpoch, own string) error {
	return fmt.Errorf("%w: the database's KEK epoch is %q, this server's KEK epoch is %q. "+
		"The KEK was changed on another host (`admin encryption rotate-kek` or `migrate-provider`) and this server still has the "+
		"key files and passphrase from before the change: copy the current key files (dek.key, kek.salt, keyset.manifest.json) from "+
		"the host that changed the KEK, set the current master passphrase or key provider, and restart this server. "+
		"On Kubernetes, do not roll back the key Secret or the master passphrase Secret to the pre-rotation ones (a `helm rollback` "+
		"across a KEK change is refused the same way): update them to the current key set. "+
		"Starting with this KEK would sign audit checkpoints under the old audit key, which every server on the new key set "+
		"reports as a broken audit chain", ErrKEKEpochMismatch, dbEpoch, own)
}

// verifyOrSeedKEKEpoch is the start-up check (see the file comment). own is
// this server's KEK epoch.
func verifyOrSeedKEKEpoch(db *gorm.DB, own string) error {
	v, found, err := readMetadata(db, kekEpochKey)
	if err != nil {
		return err
	}
	next, nextFound, err := readMetadata(db, kekEpochNextKey)
	if err != nil {
		return err
	}
	if !found {
		// First boot, or the first boot of a database a pre-fence binary served:
		// nothing to compare with, so record this KEK.
		res := db.Clauses(clause.OnConflict{DoNothing: true}).
			Create(&models.SystemMetadata{Key: kekEpochKey, Value: own, UpdatedAt: time.Now().UTC()})
		if res.Error != nil {
			return fmt.Errorf("seed KEK epoch: %w", res.Error)
		}
		if v, _, err = readMetadata(db, kekEpochKey); err != nil {
			return err
		}
		if v == own {
			log.Printf("KEK epoch recorded for this database: %s", own)
		}
	}
	if v != own && nextFound && next == own {
		// A key change committed its key files and stopped before its last
		// database step; this server holds the KEK it moved to.
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := upsertMetadata(tx, kekEpochKey, own); err != nil {
				return err
			}
			return tx.Where("key = ? AND value = ?", kekEpochNextKey, own).Delete(&models.SystemMetadata{}).Error
		}); err != nil {
			return fmt.Errorf("complete an interrupted KEK change: %w", err)
		}
		log.Printf("[WARN] completed a KEK change whose last database step was interrupted: the KEK epoch is now this server's (%s)", own)
		return nil
	}
	if v != own {
		return kekEpochMismatchError(v, own)
	}
	if nextFound && next == own {
		_ = db.Where("key = ? AND value = ?", kekEpochNextKey, own).Delete(&models.SystemMetadata{}).Error
	}
	return nil
}

// CheckKEKEpoch is the read-only form of the fence for every other command that
// writes with this host's key files: a key writer (rotate, upgrade-aad, and
// rotate-kek / migrate-provider before their prepare step) and `admin backup`.
// It accepts what PrepareKEKEpochChange accepts: no system_metadata table or no
// epoch row (nothing seeded yet), the epoch is own, or a prepared change's next
// row is own (the change committed this host's key files and stopped before its
// last database step). Anything else is ErrKEKEpochMismatch: a DEK rotation on
// such a host leaves a database no key set can start on (the stale set is
// refused for its KEK, the current one for its DEK), and its backup restores
// into a server that is refused at start. A failed read is returned (fail closed).
func CheckKEKEpoch(db *gorm.DB, own string) error {
	if seeded, err := kekEpochTableSeeded(db); err != nil || !seeded {
		return err
	}
	v, found, err := readMetadata(db, kekEpochKey)
	if err != nil {
		return err
	}
	if !found || v == own {
		return nil
	}
	next, nextFound, err := readMetadata(db, kekEpochNextKey)
	if err != nil {
		return err
	}
	if nextFound && next == own {
		return nil
	}
	return fmt.Errorf("%w: the database's KEK epoch is %q, this host's KEK epoch is %q. The KEK was changed on another host "+
		"(`admin encryption rotate-kek` or `migrate-provider`) and this host still has the key files and passphrase from before "+
		"the change: copy the current key files (dek.key, kek.salt, keyset.manifest.json) from the host that changed the KEK, "+
		"set the current master passphrase or key provider, then run the command again", ErrKEKEpochMismatch, v, own)
}

// PrepareKEKEpochChange is the key-change command's first database step, run
// before any key file is written: it refuses when this host's KEK (oldEpoch) is
// not the database's current KEK, and records newEpoch as the epoch the change
// moves to. A database without the system_metadata table (never served) has
// nothing to fence: the first server start seeds the epoch.
func PrepareKEKEpochChange(db *gorm.DB, oldEpoch, newEpoch string) error {
	if seeded, err := kekEpochTableSeeded(db); err != nil || !seeded {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		v, found, err := readMetadata(tx, kekEpochKey)
		if err != nil {
			return err
		}
		next, nextFound, err := readMetadata(tx, kekEpochNextKey)
		if err != nil {
			return err
		}
		if found && v != oldEpoch && (!nextFound || next != oldEpoch) {
			return fmt.Errorf("%w: refusing to change the KEK: the database's KEK epoch is %q but this host's is %q, so this host's "+
				"key files are not the database's current key set; run the key change on a host that has them", ErrKEKEpochMismatch, v, oldEpoch)
		}
		if err := upsertMetadata(tx, kekEpochNextKey, newEpoch); err != nil {
			return fmt.Errorf("record the KEK change: %w", err)
		}
		return nil
	})
}

// CommitKEKEpochChange is the key-change command's last database step, run
// once the new key files are durable: the KEK epoch becomes newEpoch and the
// next row is dropped, in one transaction. From here a server on the old key
// files is refused at start.
func CommitKEKEpochChange(db *gorm.DB, newEpoch string) error {
	if seeded, err := kekEpochTableSeeded(db); err != nil || !seeded {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := upsertMetadata(tx, kekEpochKey, newEpoch); err != nil {
			return fmt.Errorf("record the new KEK epoch: %w", err)
		}
		return tx.Where("key = ?", kekEpochNextKey).Delete(&models.SystemMetadata{}).Error
	})
}

// AbortKEKEpochChange drops the next row of a key change whose key files were
// not changed. Best effort: a leftover row names a KEK no key file holds.
func AbortKEKEpochChange(db *gorm.DB, newEpoch string) {
	if seeded, err := kekEpochTableSeeded(db); err != nil || !seeded {
		if err != nil {
			log.Printf("[WARN] could not remove the record of an aborted KEK change: %v", err)
		}
		return
	}
	if err := db.Where("key = ? AND value = ?", kekEpochNextKey, newEpoch).Delete(&models.SystemMetadata{}).Error; err != nil {
		log.Printf("[WARN] could not remove the record of an aborted KEK change: %v", err)
	}
}
