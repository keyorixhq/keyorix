// service_rotation.go — DEK rotation, key ops, and shutdown for Service.
//
// RotateDEKWithSweep, ValidateKeyFiles, FixKeyFilePermissions,
// GetKeyVersion, CleanPendingDEK, Shutdown.
// For encrypt/decrypt see service.go.
package encryption

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/securefiles"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// dekRotationPromotePendingKey is the system_metadata key of the DEK-sweep rotation redo
// marker. It is written INSIDE the sweep's re-encryption transaction (so it becomes durable
// atomically with the rows moving to the new DEK) and cleared once the new DEK file is
// promoted. Its presence at startup means: the sweep committed (rows are under the NEW DEK)
// but the dek.key.pending → dek.key promotion may not have completed — crash recovery must
// finish it. Its value is the new key version, for the recovery log line, followed by
// dekRotationPendingHashTag and the SHA-256 of the pending DEK file the rotation staged
// (dekRotationMarkerValue). Not secret.
const dekRotationPromotePendingKey = "dek_rotation.promote_pending"

// dekRotationPendingHashTag separates the key version from the pending DEK file's
// hash in the redo marker's value. The hash binds the marker to the one
// dek.key.pending its rotation staged: rotate-kek and migrate-provider stage a
// dek.key.pending too (the same DEK, wrapped under a KEK the key directory does not
// have yet), and a marker that outlived its rotation (its clear is best-effort, and
// on PostgreSQL recovery keeps it on purpose in a key directory without a pending
// DEK) must not make recovery promote that file (KEY-HYGIENE-1 F12).
const dekRotationPendingHashTag = " pending-sha256="

// dekRotationMarkerValue is the redo marker's value for a rotation to newKeyVersion
// that staged pending as dek.key.pending.
func dekRotationMarkerValue(newKeyVersion string, pending []byte) string {
	sum := sha256.Sum256(pending)
	return newKeyVersion + dekRotationPendingHashTag + hex.EncodeToString(sum[:])
}

// parseDEKRotationMarker splits a redo marker's value. pendingHash is "" for a
// marker written before the hash was added: for such a marker the KEK decides
// whether the pending DEK is its rotation's (settleUnboundRedoMarker).
func parseDEKRotationMarker(value string) (version, pendingHash string) {
	version, pendingHash, _ = strings.Cut(value, dekRotationPendingHashTag)
	return version, pendingHash
}

// readPendingDEK reads this key directory's dek.key.pending.
func (s *Service) readPendingDEK() ([]byte, error) {
	return securefiles.SafeReadFile(s.keyManager.baseDir, s.keyManager.dekPath+".pending")
}

// DEKRotationPromotePendingMetadataKey is dekRotationPromotePendingKey for
// callers outside the package (`admin backup` refuses on it, #4104).
const DEKRotationPromotePendingMetadataKey = dekRotationPromotePendingKey

// RotateDEKWithSweep performs a true DEK rotation with a full re-encryption
// sweep of all DEK-encrypted database rows (ADR-010).
//
// The DB transaction is owned here: committed on sweep success, rolled back on
// any failure. The old DEK remains active if anything fails. This is a
// write-locking operation — avoid accepting write traffic during the sweep:
// every Encrypt*/Decrypt* on this Service waits from the sweep's start until
// the Service has swapped to the new DEK (#4654).
//
// Returns the completed SweepResult so callers (the rotate CLI) can report every
// field of it to the operator, not just the subset logged below.
func (s *Service) RotateDEKWithSweep(passphrase string, db *gorm.DB) (*SweepResult, error) {
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return nil, fmt.Errorf("encryption service not initialized")
	}
	s.mu.RUnlock()

	// Refuse to rotate against a live server (#92): if a server holding this DEK
	// is running, promoting a new DEK here would leave it silently encrypting new
	// writes under the OLD key and unable to decrypt rows the sweep re-encrypts,
	// until its next restart — a permanent-loss window if that restart is delayed
	// or never happens. AcquireExclusiveKeyLock is released by the deferred
	// Shutdown() the CLI already calls after this function returns.
	if err := s.AcquireExclusiveKeyLock(); err != nil {
		return nil, fmt.Errorf("refusing to rotate: %w", WithLockContentionHint(err, "stop the running server before rotating"))
	}

	// Ensure the redo-marker table exists before the sweep transaction writes it (the marker
	// is the crash-consistency mechanism — ADR-010). Idempotent: a no-op on a fully-migrated
	// production DB, where system_metadata already exists (bootstrap marker, audit high-water).
	// Keeping it here makes the rotation self-contained so the marker never depends on external
	// migration ordering.
	if err := db.AutoMigrate(&models.SystemMetadata{}); err != nil {
		return nil, fmt.Errorf("ensure rotation redo-marker table: %w", err)
	}
	// An admin binary older than the database's servers must not rotate it
	// (rotation_protocol.go): refuse before any key file or row is written.
	if err := refuseNewerRotationProtocol(db); err != nil {
		return nil, err
	}
	// A database the previous release last served still has api_clients and
	// api_tokens, which this sweep no longer covers (#2541): migrate first.
	if err := refuseLegacyServiceAccountTables(db, "rotate the DEK"); err != nil {
		return nil, err
	}
	// The KEK epoch (#4992): a host whose key files are from before a
	// rotate-kek / migrate-provider run elsewhere must not rotate the DEK, or
	// the database is left on a DEK no key set can start with. Here, not only
	// in the callers' openers, so every DEK rotation entry point is fenced.
	ownKEK, err := s.KEKEpoch()
	if err != nil {
		return nil, fmt.Errorf("refusing to rotate: read this host's KEK epoch (nothing was changed): %w", err)
	}
	if err := CheckKEKEpoch(db, ownKEK); err != nil {
		return nil, fmt.Errorf("refusing to rotate: %w", err)
	}

	// A redo marker left by an earlier, completed rotation (its rename happened,
	// the marker delete did not) must be gone before this rotation stages its
	// pending DEK: if this rotation crashed before its commit, recovery would
	// otherwise promote the uncommitted DEK.
	if err := s.clearCompletedRotationMarker(db); err != nil {
		return nil, fmt.Errorf("clear the redo marker of an earlier DEK rotation: %w", err)
	}

	// Leave a key-material row (the rotation protocol, keyMaterialMetadataKeys)
	// in this database before dek.key.pending is staged. A database no server
	// has started yet (rotate right after init) holds none, and a crash between
	// the staging and the sweep commit then left a pending DEK that boot refused
	// as another database's (ErrPendingDEKWithoutDEKEpoch) instead of moving it
	// aside as an uncommitted rotation's. Committed on its own: the sweep
	// transaction records it again.
	if err := recordDEKRotationProtocol(db); err != nil {
		return nil, fmt.Errorf("refusing to rotate: %w", err)
	}

	// Write gate (#4654, INV-ENCRYPTION-dek-sweep-holds-service-write-lock): hold
	// s.mu for writing from before the sweep until the Service has swapped to the
	// new DEK. Encrypt* read the pair (s.encryptionService, key version) under
	// s.mu.RLock; with only km.mu held across the sweep, a write that waited on
	// GetKeyVersion resumed after the key manager published the new version but
	// before the swap, and sealed under the superseded DEK a value labelled with
	// the new version, which never opened again. Readers wait too (they used to
	// fail closed on swept rows between the commit and the swap). Deferred, so a
	// panic in the sweep (or a crash seam) releases it. Lock order: s.mu → km.mu
	// → flock (keymanager_state.go); nothing under km.mu takes s.mu.
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return nil, fmt.Errorf("encryption service not initialized")
	}

	var sweepResult *SweepResult
	sweepFn := func(oldSvc, newSvc *EncryptionService, newKeyVersion string) (err error) {
		// Cross-replica DEK epoch (#3337, dek_epoch.go; PostgreSQL only): fence
		// every replica's encrypted writes before the sweep, and lift the fence
		// again if the rotation fails before its transaction commits. Registered
		// before the recover below, so it runs after it and sees the panic's err.
		var fence *rotationEpochFence
		if dekEpochApplies(db) {
			if fence, err = fenceDEKEpochForRotation(db, oldSvc); err != nil {
				return err
			}
			defer func() {
				if err != nil {
					fence.lift(db)
				}
			}()
		}
		tx := db.Begin()
		if tx.Error != nil {
			return fmt.Errorf("failed to begin transaction: %w", tx.Error)
		}
		// Named return + explicit assignment here (not a bare "if recover() != nil"): with an
		// unnamed return, recovering from a panic makes this closure return nil regardless of
		// what panicked, so RotateDEKWithSweep below would see err == nil and promote the new
		// DEK / wipe the old one / delete backups even though the sweep transaction was rolled
		// back and the rows never moved to the new DEK. See
		// docs/findings/2026-09-20-FINDING-sweepfn-panic-recovery-swallows-failure.md.
		committed := false
		defer func() {
			if r := recover(); r != nil {
				if committed {
					// Rows and marker are under the new DEK: keep its pending file.
					err = fmt.Errorf("re-encryption sweep panicked after its commit: %v: %w", besteffort.OneLine(r), errSweepOutcomeUnknown)
					return
				}
				tx.Rollback()
				err = fmt.Errorf("re-encryption sweep panicked: %v", besteffort.OneLine(r))
			}
		}()

		if fence != nil {
			if err := fence.lockSweptTables(tx); err != nil {
				tx.Rollback()
				return err
			}
		}
		// Pre-commit decrypt check (sweep_verify.go): a sample round trip before
		// the sweep, then every rewritten row read back and opened with the new
		// DEK before the commit. Any failure rolls the whole sweep back.
		if err := rewrapCanary(tx, oldSvc, newSvc, newKeyVersion); err != nil {
			tx.Rollback()
			return err
		}
		result, err := SweepAllTables(tx, oldSvc, newSvc, newKeyVersion, false)
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("sweep failed: %w", err)
		}
		if err := verifySweepBeforeCommit(tx, newSvc, result); err != nil {
			tx.Rollback()
			return err
		}
		if fence != nil {
			// Same transaction as the re-encryption: the epoch names the new DEK
			// exactly when the rows are under it.
			if err := fence.commitNewEpoch(tx, newSvc); err != nil {
				tx.Rollback()
				return err
			}
		} else if db.Name() == "sqlite" {
			// SQLite is single node, so there is no cross-replica fence (fence is
			// nil), but the boot guard now verifies the epoch on SQLite too
			// (SQLITE-DEK-EPOCH-1): move it to the new DEK in the same transaction
			// as the re-encryption, so the next boot under the new DEK still matches.
			if err := setDEKEpochOnSQLiteRotation(tx, newSvc); err != nil {
				tx.Rollback()
				return err
			}
		}
		// Write-ahead redo marker (crash-consistency, ADR-010): in the SAME transaction as
		// the row re-encryption, record that a new DEK version is committed and its on-disk
		// promotion is pending. This commits atomically with the rows — so if we crash in the
		// window between this commit and the dek.key.pending → dek.key rename that
		// keyManager.RotateDEKWithSweep does next, startup recovery (RecoverInterruptedRotation)
		// sees the marker and finishes the promotion instead of discarding the new DEK. The
		// pending DEK file was already fsync'd (data + dir entry) before this commit, so the
		// invariant "marker durable ⇒ new DEK durably present" always holds.
		// The marker names the pending file by its hash (dekRotationPendingHashTag).
		pending, err := s.readPendingDEK()
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("read the pending DEK for the DEK-rotation redo marker: %w", err)
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "key"}},
			DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
		}).Create(&models.SystemMetadata{Key: dekRotationPromotePendingKey, Value: dekRotationMarkerValue(newKeyVersion, pending)}).Error; err != nil {
			tx.Rollback()
			return fmt.Errorf("failed to write DEK-rotation redo marker: %w", err)
		}
		if err := recordDEKRotationProtocol(tx); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit().Error; err != nil {
			// A failed COMMIT does not say the transaction did not commit (the
			// connection can drop after the server committed): keep the new DEK.
			return fmt.Errorf("failed to commit sweep transaction: %w (%w)", err, errSweepOutcomeUnknown)
		}
		committed = true

		// Log (and, via the returned SweepResult, report to the CLI operator) every
		// field of the result — not just the original 5 of 8 "Swept" counts. The 3
		// previously-omitted fields here (mfa_secrets, dynamic_secret_configs,
		// dynamic_secret_leases) are exactly the tables #422's sweep-gap fix added;
		// silently under-reporting them left an operator with no visibility into
		// whether that fix's own sweeps ran, even after the data itself was safe.
		log.Printf("✅ Sweep committed: %d secret_versions, %d password_resets, %d mfa_secrets, %d dynamic_secret_configs, %d dynamic_secret_leases, %d notification_channels, %d tls_ca, %d acme_cache re-encrypted (%d legacy AAD upgraded)",
			result.SecretVersionsSwept, result.AccountResetsSwept, result.MFASecretsSwept,
			result.DynamicSecretConfigsSwept, result.DynamicSecretLeasesSwept,
			result.NotificationChannelsSwept, result.TLSCAsSwept, result.ACMECacheEntriesSwept, result.LegacyAADUpgraded)
		sweepResult = result
		return nil
	}

	if err := s.keyManager.RotateDEKWithSweep(passphrase, sweepFn); err != nil {
		return nil, fmt.Errorf("DEK rotation with sweep failed: %w", err)
	}

	// The new DEK is now the active file. Clear the redo marker so a later startup does not
	// treat this completed rotation as interrupted. Best-effort: if it fails (or a crash
	// lands between the rename above and here), recovery still no-ops safely — it finds the
	// marker but no pending file (already renamed away) and just clears it then.
	if err := db.Where("key = ?", dekRotationPromotePendingKey).Delete(&models.SystemMetadata{}).Error; err != nil {
		log.Printf("[WARN] DEK rotation completed but failed to clear the redo marker (harmless — recovery will clear it): %v", err)
	}

	// Still under the s.mu write lock taken before the sweep.
	dek := s.keyManager.GetDEK()
	encSvc, err := NewEncryptionService(dek)
	if err != nil {
		return nil, fmt.Errorf("failed to recreate encryption service after rotation: %w", err)
	}
	// The old encryption service wraps the now-superseded DEK (a distinct copy from
	// s.keyManager.GetDEK(), not the keyState.dek slice the key manager itself
	// already wipes) and is about to be discarded — wipe its DEK copy from memory
	// here, like every other DEK-bearing variable in this package.
	if s.encryptionService != nil {
		s.encryptionService.WipeDEK()
	}
	s.encryptionService = encSvc
	return sweepResult, nil
}

// PreviewRotationSweep performs a READ-ONLY dry run of the same table/row
// traversal RotateDEKWithSweep's sweep uses, so an operator can see exactly what a
// real rotation would touch — table names and row counts — before committing to
// that write-locking, irreversible operation.
//
// It makes NO changes whatsoever: the current encryption service is used as BOTH
// oldSvc and newSvc (no new DEK is generated, nothing is written to the key
// directory), SweepAllTables is invoked with dryRun=true (which skips every
// per-row Updates() write while still performing every SELECT/decrypt/re-encrypt/
// count step, so the preview is accurate and would surface a row that couldn't be
// decrypted), and the wrapping transaction is unconditionally rolled back —
// never committed — regardless of outcome.
func (s *Service) PreviewRotationSweep(db *gorm.DB) (*SweepResult, error) {
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return nil, fmt.Errorf("encryption service not initialized")
	}
	svc := s.encryptionService
	keyVersion := s.keyManager.GetKeyVersion()
	s.mu.RUnlock()

	tx := db.Begin()
	if tx.Error != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", tx.Error)
	}
	// Always rolled back — a dry run must never persist anything, no matter what.
	defer tx.Rollback()
	defer func() {
		if recover() != nil {
			tx.Rollback()
		}
	}()
	// In the transaction the sweep reads, so the check and the sweep see the same tables.
	if err := refuseLegacyServiceAccountTables(tx, "preview a DEK rotation"); err != nil {
		return nil, err
	}

	result, err := SweepAllTables(tx, svc, svc, keyVersion, true)
	if err != nil {
		return nil, fmt.Errorf("dry-run sweep preview failed: %w", err)
	}
	return result, nil
}

// AADUpgradeCount is one table's line of an upgrade-aad run or preview: the
// encrypted rows it re-encrypts and how many of them are still in the legacy
// no-AAD form (the rows the run binds).
type AADUpgradeCount struct {
	Table  string
	Rows   int
	Legacy int
}

// authAADUpgradeSweeps are the tables upgrade-aad binds, in sweep order.
// password_resets holds rows the `auth-encryption migrate` of v0.1.0-v0.91.0
// wrote without AAD (KEY-HYGIENE-TAILS-1 item 3; api_tokens and api_clients
// were the other two until #2541 dropped them).
// TestUpgradeAuthAAD_CoversEverySweepThatUpgradesLegacyRows fails when
// SweepAllTables gains a sweep that upgrades legacy rows and is neither here
// nor exempted there with the reason.
var authAADUpgradeSweeps = []struct {
	table string
	sweep func(tx *gorm.DB, oldSvc, newSvc *EncryptionService, newKeyVersion string, dryRun bool) (int, int, error)
}{
	{"password_resets", sweepPasswordResets},
	{"mfa_secrets", sweepMFASecrets},
	{"dynamic_secret_configs", sweepDynamicSecretConfigs},
	{"dynamic_secret_leases", sweepDynamicSecretLeases},
}

// sweepAuthAAD runs authAADUpgradeSweeps in tx under one DEK (svc decrypts and
// re-encrypts). dryRun skips each sweep's write only.
func sweepAuthAAD(tx *gorm.DB, svc *EncryptionService, keyVersion string, dryRun bool) ([]AADUpgradeCount, error) {
	counts := make([]AADUpgradeCount, 0, len(authAADUpgradeSweeps))
	for _, t := range authAADUpgradeSweeps {
		rows, legacy, err := t.sweep(tx, svc, svc, keyVersion, dryRun)
		if err != nil {
			return nil, fmt.Errorf("%s AAD upgrade failed: %w", t.table, err)
		}
		counts = append(counts, AADUpgradeCount{Table: t.table, Rows: rows, Legacy: legacy})
	}
	return counts, nil
}

// beginAuthAAD starts the transaction of an upgrade-aad run or preview.
func (s *Service) beginAuthAAD(db *gorm.DB) (*gorm.DB, *EncryptionService, string, error) {
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return nil, nil, "", fmt.Errorf("encryption service not initialized")
	}
	svc := s.encryptionService
	keyVersion := s.keyManager.GetKeyVersion()
	s.mu.RUnlock()
	tx := db.Begin()
	if tx.Error != nil {
		return nil, nil, "", fmt.Errorf("failed to begin transaction: %w", tx.Error)
	}
	// In the transaction the sweep reads, so the check and the sweep see the same tables.
	if err := refuseLegacyServiceAccountTables(tx, "upgrade AAD"); err != nil {
		tx.Rollback()
		return nil, nil, "", err
	}
	return tx, svc, keyVersion, nil
}

// PreviewAuthAADUpgrade is upgrade-aad's dry run: every read, decrypt and
// re-encrypt of the real run, per table, and no write (the sweeps skip their
// updates and the transaction is always rolled back). A row the real run could
// not decrypt fails the preview the same way.
func (s *Service) PreviewAuthAADUpgrade(db *gorm.DB) ([]AADUpgradeCount, error) {
	tx, svc, keyVersion, err := s.beginAuthAAD(db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return sweepAuthAAD(tx, svc, keyVersion, true)
}

// UpgradeAuthAAD re-encrypts every legacy, no-AAD row in the AAD-bound auth
// tables (authAADUpgradeSweeps: password_resets,
// mfa_secrets, dynamic_secret_configs, dynamic_secret_leases) UNDER THE CURRENT DEK — no
// key rotation involved. Rows already AAD-bound are re-encrypted too (a fresh
// nonce, same AAD), so the sweep is idempotent and safe to re-run.
//
// This exists so closing the #94 AAD-transplant exposure for these tables doesn't
// require an operator to perform a full, write-locking DEK rotation (RotateDEKWithSweep)
// — a live install can run this on its own schedule (or a one-off CLI invocation)
// while the DEK stays exactly as it was. secret_versions rows are NOT touched here:
// they've been AAD-bound since the M2 migration and are only ever upgraded as a
// side effect of a real DEK rotation's sweep.
//
// The DB transaction is owned here, matching RotateDEKWithSweep: committed on
// success, rolled back on any failure.
func (s *Service) UpgradeAuthAAD(db *gorm.DB) (*SweepResult, error) {
	tx, svc, keyVersion, err := s.beginAuthAAD(db)
	if err != nil {
		return nil, err
	}
	defer func() {
		if recover() != nil {
			tx.Rollback()
		}
	}()
	counts, err := sweepAuthAAD(tx, svc, keyVersion, false)
	if err != nil {
		tx.Rollback()
		return nil, err
	}
	if err := tx.Commit().Error; err != nil {
		return nil, fmt.Errorf("failed to commit AAD upgrade transaction: %w", err)
	}
	result := &SweepResult{}
	for _, c := range counts {
		switch c.Table {
		case "password_resets":
			result.AccountResetsSwept = c.Rows
		case "mfa_secrets":
			result.MFASecretsSwept = c.Rows
		case "dynamic_secret_configs":
			result.DynamicSecretConfigsSwept = c.Rows
		case "dynamic_secret_leases":
			result.DynamicSecretLeasesSwept = c.Rows
		}
		result.LegacyAADUpgraded += c.Legacy
	}
	log.Printf("✅ AAD upgrade committed: %d password_resets, %d mfa_secrets, %d dynamic_secret_configs, %d dynamic_secret_leases re-encrypted (%d legacy AAD upgraded)",
		result.AccountResetsSwept, result.MFASecretsSwept, result.DynamicSecretConfigsSwept, result.DynamicSecretLeasesSwept, result.LegacyAADUpgraded)
	return result, nil
}

// RotateKEKPassphrase changes the master passphrase without re-encrypting the
// database. It re-wraps the current DEK under a new KEK derived from
// newPassphrase + a fresh random salt. The DEK value is unchanged, so all
// existing ciphertext stays valid. Evidence-signing and audit-checkpoint key
// fingerprints will change because those keys are KEK-derived.
//
// The old passphrase is verified against the on-disk wrapped DEK before any
// file is modified. The server must be stopped (exclusive key lock must not
// be held by another process) before running this command.
func (s *Service) RotateKEKPassphrase(oldPassphrase, newPassphrase string) error {
	return s.RotateKEKPassphraseWithPrepare(oldPassphrase, newPassphrase, nil)
}

// RotateKEKPassphraseWithPrepare is RotateKEKPassphrase with an
// AuditKeyChangePrepare callback run before any key file is written.
func (s *Service) RotateKEKPassphraseWithPrepare(oldPassphrase, newPassphrase string, prepare AuditKeyChangePrepare) error {
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return fmt.Errorf("encryption service not initialized")
	}
	s.mu.RUnlock()

	// Self-enforce the same exclusive server-vs-CLI lock RotateDEKWithSweep and
	// RewrapDEKWithProvider already take internally, rather than relying solely on
	// the CLI caller (rotate-kek) to acquire it first, as defense in depth.
	// Idempotent — a no-op if this Service (or its caller) already holds it.
	if err := s.AcquireExclusiveKeyLock(); err != nil {
		return fmt.Errorf("refusing to rotate KEK: %w", WithLockContentionHint(err, "stop the running server before rotating"))
	}

	// Not under s.mu (#4625): the rotation changes no Service field (the DEK,
	// hence s.encryptionService, is unchanged) and the key manager serialises
	// it against Initialize, Wipe and other rotations itself (rotateMu + DEK
	// flock, keymanager_state.go), so EncryptSecret/DecryptSecret and the key
	// getters keep running on the old keys until the new ones are durable.
	return s.keyManager.RotateKEKPassphraseWithPrepare(oldPassphrase, newPassphrase, prepare)
}

// RewrapDEKWithProvider re-wraps the in-memory DEK with a KEK from newProvider and
// atomically replaces the on-disk wrapped DEK (ADR-041 KEK-provider migration). The
// DEK value is unchanged, so every existing ciphertext stays valid — only the
// wrapping key changes; no data is re-encrypted and no DB lock is taken. The
// service must already be Initialized with the CURRENT provider. The caller should
// then verify the new provider unwraps the DEK before discarding the previous
// wrapped-DEK backup.
func (s *Service) RewrapDEKWithProvider(newProvider crypto.KeyProvider) error {
	return s.RewrapDEKWithProviderPrepare(newProvider, nil)
}

// RewrapDEKWithProviderPrepare is RewrapDEKWithProvider with an
// AuditKeyChangePrepare callback run before the new wrapped DEK is written.
func (s *Service) RewrapDEKWithProviderPrepare(newProvider crypto.KeyProvider, prepare AuditKeyChangePrepare) error {
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return fmt.Errorf("encryption service not initialized")
	}
	s.mu.RUnlock()

	// Refuse to re-wrap against a live server (#92, mirroring RotateDEKWithSweep):
	// without this, a concurrent `migrate-provider` run and a live server (or a
	// concurrent rotation) could race on the same dek.key.pending → dek.key path.
	// AcquireExclusiveKeyLock is released by the deferred Shutdown() the CLI
	// already calls after this function returns.
	if err := s.AcquireExclusiveKeyLock(); err != nil {
		return fmt.Errorf("refusing to re-wrap DEK: %w", WithLockContentionHint(err, "stop the running server before migrating the KEK provider"))
	}

	// Not under s.mu (#4625), for the reason RotateKEKPassphraseWithPrepare
	// gives: the re-wrap changes no Service field and serialises itself.
	return s.keyManager.RewrapDEKWithPrepare(newProvider, prepare)
}

// ValidateKeyFiles validates encryption key files exist with correct
// permissions -- the DEK/salt (ADR-004) plus any KeyProviderConfig-driven key
// material (TPM/cloud-KMS wrapped-KEK blob, Shamir share files) s.config
// declares; see internal/keyfiles.Registry.
func (s *Service) ValidateKeyFiles() error {
	return s.keyManager.checkKeyFilePerms(s.config, s.keyBaseDir, false)
}

// FixKeyFilePermissions fixes key file permissions to 0600, for the same set
// ValidateKeyFiles checks.
func (s *Service) FixKeyFilePermissions() error {
	return s.keyManager.checkKeyFilePerms(s.config, s.keyBaseDir, true)
}

// GetKeyVersion returns the current key version string.
func (s *Service) GetKeyVersion() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.initialized {
		return "unknown"
	}
	return s.keyManager.GetKeyVersion()
}

// CleanPendingDEK removes a leftover dek.key.pending file from an interrupted rotation.
// Call at startup before Initialize.
func (s *Service) CleanPendingDEK() {
	s.keyManager.CleanPendingDEK()
}

// RecoverInterruptedRotation completes or discards an interrupted DEK-sweep rotation
// (ADR-010) using the write-ahead redo marker in system_metadata. It MUST run at startup,
// BEFORE Initialize (so Initialize then loads whichever DEK this settles on), while holding
// the exclusive key lock, and it needs a DB handle for the local (sqlite/postgres) backend
// the sweep runs against.
//
//   - marker PRESENT  ⇒ the sweep's transaction committed, so the DB rows are already under
//     the NEW DEK. Promote dek.key.pending → dek.key (PromotePendingDEK is idempotent: a
//     no-op if the rename already happened), then clear the marker. This is the fix for the
//     crash window between the sweep commit and the file rename — without it CleanPendingDEK
//     would discard the only copy of the new DEK and every swept row would be unrecoverable.
//   - marker ABSENT   ⇒ no committed sweep IN THIS DATABASE. Any dek.key.pending is a
//     leftover from a pre-commit crash (or an interrupted KEK-rotation/rewrap, which keep the
//     SAME DEK), or the staged DEK of a rotation that committed in another database: this
//     start may be pointed at the wrong one (a wrong DSN, a data volume that is not
//     mounted). So the file is never deleted (settleUnmarkedPendingDEK): a database with no
//     DEK epoch and no encrypted row refuses the start, any other moves the file aside.
//
// Deterministic, no data-probing: the marker either committed with the rows or it did not.
func (s *Service) RecoverInterruptedRotation(db *gorm.DB) error {
	if db == nil {
		// No local DB to consult (e.g. remote storage). A remote backend does not run this
		// sweep, so no marker can exist; the file is still moved aside, never deleted.
		return s.settleUnmarkedPendingDEK(nil, false)
	}
	// On a brand-new install the schema may not be migrated yet; no table ⇒ no marker.
	// A failed check is not "no table": discarding the pending DEK then could
	// delete the only copy of the key a committed sweep re-encrypted under.
	if present, err := tableprobe.Exists(db, &models.SystemMetadata{}); err != nil {
		return fmt.Errorf("read DEK-rotation redo marker: %w", err)
	} else if !present {
		return s.settleUnmarkedPendingDEK(db, false)
	}

	var m models.SystemMetadata
	err := db.Where("key = ?", dekRotationPromotePendingKey).First(&m).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return s.settleUnmarkedPendingDEK(db, true) // no committed rotation in this database
	}
	if err != nil {
		return fmt.Errorf("read DEK-rotation redo marker: %w", err)
	}

	version, pendingHash := parseDEKRotationMarker(m.Value)
	// A marker bound to a pending DEK (dekRotationPendingHashTag) whose hash is not
	// this directory's dek.key.pending belongs to a rotation that is over: the
	// pending file is another key change's (rotate-kek, migrate-provider), wrapped
	// under a KEK this directory does not have. Move the file aside (never delete
	// it: the hash only says it is not this marker's DEK). SQLite (one key directory) also clears the marker; on PostgreSQL it
	// stays for clearCompletedRotationMarker, which removes it once this directory's
	// DEK is the database's current one.
	if pendingHash != "" && s.hasPendingDEK() {
		pending, err := s.readPendingDEK()
		if err != nil {
			return fmt.Errorf("read the pending DEK for the DEK-rotation redo marker: %w", err)
		}
		if sum := sha256.Sum256(pending); hex.EncodeToString(sum[:]) != pendingHash {
			aside, err := s.keyManager.movePendingDEKAside()
			if err != nil {
				return err
			}
			log.Printf("SECURITY: the DEK-rotation redo marker (key version %s) is for another pending DEK than %s.pending: that rotation is over, and this file was left by another key change (rotate-kek or migrate-provider) that did not finish; it was moved aside to %s", version, s.keyManager.dekPath, aside)
			if dekEpochApplies(db) {
				return nil
			}
			if err := db.Where("key = ?", dekRotationPromotePendingKey).Delete(&models.SystemMetadata{}).Error; err != nil {
				return fmt.Errorf("clear a completed DEK rotation's redo marker: %w", err)
			}
			return nil
		}
	}

	// A marker without a hash was written by a binary from before KEY-HYGIENE-1
	// and cannot say which pending DEK its rotation staged: the file here may be
	// that rotation's (the common case: an older release's rotation crashed
	// before its rename), or another key change's (rotate-kek, migrate-provider)
	// after the marker outlived its rotation, and promoting the latter makes
	// every later start fail to unwrap. Only the KEK tells them apart, and the
	// KEK provider exists from Initialize on: initialize settles the file and
	// the marker (settleUnboundRedoMarker). Until then both stay as they are,
	// so a start that stops before Initialize meets the same state again.
	if pendingHash == "" && s.hasPendingDEK() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.initialized {
			return fmt.Errorf("DEK-rotation redo marker without a pending-DEK hash: recovery must run before Initialize")
		}
		s.unboundRedo = &unboundRedoMarker{db: db, version: version}
		return nil
	}

	// Marker present ⇒ the sweep committed under a new DEK. On PostgreSQL several
	// key directories can serve one database (key_dir_lock: database, a key
	// Secret per replica, a key copy per host), and the pending DEK lives only in
	// the directory the rotation ran in. A directory without it must leave the
	// marker for that one: clearing it here made the rotating directory's next
	// recovery discard its pending file, the only copy of the DEK the rows are
	// under. This directory's server then starts only if its DEK is the
	// database's current one (DEK epoch), and clears the marker once it is
	// (clearCompletedRotationMarker).
	if !s.hasPendingDEK() && dekEpochApplies(db) {
		log.Printf("[WARN] a DEK rotation committed (new key version %s) but its new DEK is not in this key directory (no %s.pending): leaving the rotation's redo marker for the key directory that holds it. Finish the rotation there (run the admin command again in that directory) and distribute the new key set before starting this server", version, s.keyManager.dekPath)
		return nil
	}
	if err := s.keyManager.PromotePendingDEK(); err != nil {
		return fmt.Errorf("recover interrupted DEK rotation (promote): %w", err)
	}
	// What the live rotation does after its promote: the old DEK's backup and
	// migrate-backup files are superseded once the sweep committed.
	s.keyManager.deleteBackupFiles()
	if err := db.Where("key = ?", dekRotationPromotePendingKey).Delete(&models.SystemMetadata{}).Error; err != nil {
		return fmt.Errorf("recover interrupted DEK rotation (clear marker): %w", err)
	}
	log.Printf("recovered interrupted DEK rotation: promoted pending DEK to active (new key version %s)", version)
	return nil
}

// keyMaterialMetadataKeys are the system_metadata keys only a key set writes:
// the DEK and KEK epochs, the DEK's creation time, the rotation protocol and
// the rotation redo marker. Every other row (schema_epoch and the other
// migration markers CreateStorage writes, the key_dir_lock mode) is written
// before the keys are touched, so a freshly migrated database holds them too
// and they say nothing about which key set the database belongs to (#6101).
var keyMaterialMetadataKeys = []string{
	dekEpochKey, dekCreatedAtKey, dekRotationProtocolKey, dekRotationPromotePendingKey,
	kekEpochKey, kekEpochNextKey,
}

// ErrPendingDEKWithoutDEKEpoch refuses a start whose database records no DEK
// epoch nor any other key-material system_metadata row
// (keyMaterialMetadataKeys) and holds no row in any swept table
// while the key directory holds
// dek.key.pending and no redo marker claims it: such a database (empty, or no
// schema yet) cannot be the one a rotation ran against, and that file may be
// the only copy of the DEK the right database's rows are under.
var ErrPendingDEKWithoutDEKEpoch = errors.New("the key directory holds dek.key.pending but the database has no DEK epoch and no encrypted data")

// settleUnmarkedPendingDEK settles a dek.key.pending that no redo marker in db
// claims, without ever deleting it (FABLE-INFOSEC-KEYS-1 F1): it may be the
// staged DEK of a rotation that committed in another database, and then it is
// the only copy of the DEK that database's rows are under. When db is not nil,
// holds no key-material system_metadata row (keyMaterialMetadataKeys, so no DEK
// epoch; migration markers do not count; hasSchema false: no
// system_metadata table) and no row in any swept table, the start is refused with
// ErrPendingDEKWithoutDEKEpoch and the file is kept in place; otherwise it is
// moved aside (movePendingDEKAside), where the DEK epoch refusal names it
// (movedAsidePendingDEKHint). A database with data but no epoch yet (not
// started since the epoch was introduced, or initialised and not started) is
// not refused: a rotation that crashed before its commit there is an ordinary
// leftover.
func (s *Service) settleUnmarkedPendingDEK(db *gorm.DB, hasSchema bool) error {
	if !s.hasPendingDEK() {
		return nil
	}
	pendingPath := filepath.Join(s.keyManager.baseDir, s.keyManager.dekPath+".pending")
	if db != nil {
		used := false
		if hasSchema {
			var one []int
			if err := db.Model(&models.SystemMetadata{}).Select("1").Where("key IN ?", keyMaterialMetadataKeys).Limit(1).Scan(&one).Error; err != nil {
				return fmt.Errorf("decide what %s is: %w", pendingPath, err)
			}
			used = len(one) > 0
		}
		if !used {
			rows, err := holdsSweptRows(db)
			if err != nil {
				return fmt.Errorf("decide what %s is: %w", pendingPath, err)
			}
			used = rows
		}
		if !used {
			return fmt.Errorf("%w: %s is a DEK rotation's staged key and this database records no DEK, no rotation and no encrypted row, "+
				"so it is not the database that rotation ran against (wrong DSN, data volume not mounted?). "+
				"Start against the database the rotation ran on: that start finishes the rotation. "+
				"If this really is the right database, move %s out of the key directory (keep it) and start again", ErrPendingDEKWithoutDEKEpoch, pendingPath, pendingPath)
		}
	}
	aside, err := s.keyManager.movePendingDEKAside()
	if err != nil {
		return err
	}
	log.Printf("SECURITY: %s matches no DEK-rotation redo marker in this database: it is the leftover of a rotation that did not commit, "+
		"of another key change (rotate-kek or migrate-provider) that did not finish, or of a rotation that committed in another database. "+
		"It was moved aside to %s, not deleted; delete it once the server is healthy on the right database", pendingPath, aside)
	return nil
}

// holdsSweptRows reports whether any swept table (sweptModels) of db holds a
// row, soft-deleted rows included. A missing table holds none.
func holdsSweptRows(db *gorm.DB) (bool, error) {
	for _, m := range sweptModels() {
		present, err := tableprobe.Exists(db, m)
		if err != nil {
			return false, err
		}
		if !present {
			continue
		}
		var one []int
		if err := db.Unscoped().Model(m).Select("1").Limit(1).Scan(&one).Error; err != nil {
			return false, err
		}
		if len(one) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// unboundRedoMarker is a redo marker without a pending-DEK hash that
// RecoverInterruptedRotation left for initialize, with the database it is in.
type unboundRedoMarker struct {
	db      *gorm.DB
	version string
}

// settleUnboundRedoMarker settles s.unboundRedo under the KEK provider's key
// (KeyManager.settleUnboundPendingDEK): a pending file that unwraps to another
// DEK is the older release's crashed rotation, promoted as for a matching hash
// (the marker is cleared, superseded backups shredded); one holding the active
// DEK is removed; one that does not unwrap is another key change's and is moved
// aside, and the marker is settled as for a hash mismatch (SQLite clears it,
// PostgreSQL leaves it to clearCompletedRotationMarker). When the active DEK
// does not unwrap, nothing changes and Initialize reports that. Called by
// initialize with s.mu held.
func (s *Service) settleUnboundRedoMarker(provider crypto.KeyProvider) error {
	r := s.unboundRedo
	kek, err := provider.KEK()
	if err != nil {
		return fmt.Errorf("DEK-rotation redo marker without a pending-DEK hash: derive the KEK: %w", err)
	}
	defer wipeBytes(kek)
	outcome, aside, err := s.keyManager.settleUnboundPendingDEK(kek)
	if err != nil {
		return fmt.Errorf("DEK-rotation redo marker without a pending-DEK hash: %w", err)
	}
	pendingName := s.keyManager.dekPath + ".pending"
	switch outcome {
	case unboundPendingUndecided:
		return nil
	case unboundPendingPromoted:
		s.keyManager.deleteBackupFiles()
		log.Printf("recovered interrupted DEK rotation: the redo marker (key version %s) was written by an older release and names no pending DEK; %s unwraps under this key directory's KEK to a new DEK, so it is that rotation's and was promoted to active", r.version, pendingName)
	case unboundPendingDiscarded:
		s.CleanPendingDEK()
		log.Printf("[WARN] the DEK-rotation redo marker (key version %s) was written by an older release; %s holds the active DEK and was discarded", r.version, pendingName)
	case unboundPendingMovedAside:
		log.Printf("SECURITY: the DEK-rotation redo marker (key version %s) was written by an older release and names no pending DEK; %s does not unwrap under this key directory's KEK, so it is not that rotation's DEK but another key change's (rotate-kek or migrate-provider) that did not finish. It was NOT promoted and was moved aside to %s; the server starts on its current DEK. Run that key change again; the moved-aside file can be deleted once the server is healthy", r.version, pendingName, aside)
	}
	s.unboundRedo = nil
	if outcome != unboundPendingPromoted && dekEpochApplies(r.db) {
		return nil
	}
	if err := r.db.Where("key = ?", dekRotationPromotePendingKey).Delete(&models.SystemMetadata{}).Error; err != nil {
		return fmt.Errorf("clear a DEK rotation's redo marker without a pending-DEK hash: %w", err)
	}
	return nil
}

// hasPendingDEK reports whether this key directory holds dek.key.pending.
func (s *Service) hasPendingDEK() bool {
	_, err := os.Lstat(filepath.Join(s.keyManager.baseDir, s.keyManager.dekPath+".pending"))
	return err == nil
}

// clearCompletedRotationMarker removes a DEK-rotation redo marker whose
// rotation has completed: this key directory holds no pending DEK and, on
// PostgreSQL, the database's DEK epoch is this service's own DEK, so the rows
// are under the DEK this directory already has. The epoch comparison is part of
// the DELETE, so a marker is never removed for a rotation whose new DEK is
// elsewhere. On SQLite (one key directory) RecoverInterruptedRotation already
// settled the marker. Must run after Initialize.
func (s *Service) clearCompletedRotationMarker(db *gorm.DB) error {
	if !dekEpochApplies(db) || s.hasPendingDEK() {
		return nil
	}
	s.mu.RLock()
	if !s.initialized {
		s.mu.RUnlock()
		return fmt.Errorf("encryption service not initialized")
	}
	own, err := s.encryptionService.Fingerprint()
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	res := db.Where("key = ? AND EXISTS (SELECT 1 FROM system_metadata e WHERE e.key = ? AND e.value = ?)",
		dekRotationPromotePendingKey, dekEpochKey, own).Delete(&models.SystemMetadata{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected > 0 {
		log.Printf("cleared the redo marker of a completed DEK rotation (this key directory holds the database's current DEK)")
	}
	return nil
}

// AcquireExclusiveKeyLock takes an exclusive, non-blocking OS advisory lock on
// the key directory, so no OTHER process using the same DEK — another server
// instance, or a concurrent rotation — can hold it at the same time (#92). The
// server calls this BEFORE Initialize (not after — see server/main.go's
// initializeEncryption), so first-boot key generation itself
// (the provider's first-run key file, then ensureWrappedDEKExists, an
// unlocked check-then-write) is race-protected too, not just steady-state DEK
// access; the lock is then held for the server's whole lifetime. Rotation
// calls it at the start of RotateDEKWithSweep, after its own Initialize has
// already run (held only for the sweep). Either way it is released by
// Shutdown. Deliberately does NOT require the Service to be initialized: the
// lock only needs keyManager.baseDir, which is fixed at construction
// (NewService/NewKeyManager), so it can be taken before any key material
// exists on disk — unlike AcquireSharedKeyLock, which is only ever used after
// Initialize by read-only CLI commands. Idempotent: a second call while
// already held by this Service is a no-op.
func (s *Service) AcquireExclusiveKeyLock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.serverLock != nil {
		return nil
	}
	if s.keyPathErr != nil {
		return s.keyPathErr // #4249: the lock would be another file than every other process's
	}
	f, err := acquireExclusiveKeyLock(s.keyManager.baseDir, s.keyManager.dekPath)
	if err != nil {
		return err
	}
	s.serverLock = f
	return nil
}

// WrappedDEKExists reports whether the wrapped DEK file is already on disk, i.e.
// whether Initialize will load existing key material rather than generate it.
// Read it before Initialize (AuthEncryption.WrappedDEKExists is the same check).
func (s *Service) WrappedDEKExists() bool {
	return s.keyManager.wrappedDEKExists()
}

// KeyLockPath is the absolute path of the lock file AcquireExclusiveKeyLock and
// AcquireSharedKeyLock open (creating it when missing).
func (s *Service) KeyLockPath() string {
	return keyLockDisplayPath(s.keyManager.baseDir, s.keyManager.dekPath)
}

// AcquireSharedKeyLock takes a shared, non-blocking OS advisory lock on the same
// key-directory lock file AcquireExclusiveKeyLock uses (#196). It is for local,
// short-lived CLI commands that read (or, for upgrade-aad, write under) the
// CURRENT DEK without themselves rotating it — status/validate/fix-perms/
// upgrade-aad/init. Unlike AcquireExclusiveKeyLock, any number of Services can
// hold the shared lock at the same time, so ordinary concurrent CLI invocations
// never contend with each other over it — but it is refused outright while a
// live server or an in-progress rotation/migrate-provider holds the lock
// exclusively, so those commands fail fast instead of racing a DEK that's
// concurrently being replaced. Released by Shutdown, same as the exclusive
// lock. Idempotent: a second call while this Service already holds either kind
// of lock is a no-op.
func (s *Service) AcquireSharedKeyLock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return fmt.Errorf("encryption service not initialized")
	}
	if s.serverLock != nil {
		return nil
	}
	f, err := acquireSharedKeyLock(s.keyManager.baseDir, s.keyManager.dekPath)
	if err != nil {
		return err
	}
	s.serverLock = f
	return nil
}

// Shutdown cleanly wipes the DEK from memory and releases the exclusive key
// lock, if this Service was holding one.
func (s *Service) Shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch != nil {
		s.epoch.close()
		s.epoch = nil
	}
	if s.keyManager != nil {
		s.keyManager.Wipe()
	}
	// s.keyManager.Wipe() only zeroes keyState.dek — s.encryptionService.dek is a
	// separate copy (made via s.keyManager.GetDEK() in Initialize/RotateDEKWithSweep)
	// and was never wiped, unlike every other DEK-bearing variable in this package.
	if s.encryptionService != nil {
		s.encryptionService.WipeDEK()
		s.encryptionService = nil
	}
	releaseKeyLock(s.serverLock)
	s.serverLock = nil
	s.initialized = false
}

// AcquireKeyFileReadLock holds the key-file REWRITE lock (<dek_path>.lock,
// see keymanager_filelock.go) in SHARED mode and returns its release func.
// While it is held, no key-file rewriter (DEK rotation and its re-encryption
// sweep, KEK-passphrase rotation, provider migration) can write -- each takes
// that lock exclusively for its whole write -- so a caller reading the key
// files and a database snapshot under it gets a mutually consistent pair.
//
// It is NOT the server-vs-CLI dek.lock (AcquireExclusiveKeyLock/
// AcquireSharedKeyLock) and does not conflict with a live server, which
// holds dek.lock for its lifetime but never rewrites key files after
// startup. Its one caller is `admin backup`'s live-server path (#2602).
// Deliberately does NOT require the Service to be initialized: it needs only
// the configured key paths, and its caller never initializes against the
// live key directory.
func (s *Service) AcquireKeyFileReadLock() (release func(), err error) {
	if s.keyManager.configErr != nil {
		return nil, s.keyManager.configErr
	}
	l, err := s.keyManager.tryAcquireSharedKeyLock()
	if err != nil {
		return nil, err
	}
	return l.release, nil
}
