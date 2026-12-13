package core

import (
	"context"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditWitnessSource is the verification-failure source for a host witness
// file that certifies more than the database (auditWitnessAboveDatabase).
const auditWitnessSource = "witness"

// auditWitnessAboveDatabase compares the host's high-water witness file (SQLite
// installs, design-b3-backup-v2.md §6.3) with the mark cp, signed under seal
// binding b, that is about to be mirrored into it. It returns why the file must
// be left in place, or "" when replacing it never lowers what it certifies.
//
// The database mark only grows while the database file stays the same file. A
// copy of the file from before puts its older mark back, and the next
// checkpoint would mirror that lower mark over the only record outside the
// database (129-C11). So the order is auditverify.HighWaterOrder's: more seals
// first (an accepted loss lowers the count), then the count. Under the same
// seals the witness's head row must still carry the hash it certified: SQLite
// hands out the ids of the rows the copy lacks again, so a rolled-back chain
// that grew past the old count shows there. A missing head row is not counted
// (a retention purge removes rows legitimately).
//
// A missing witness, or one that is not a regular file or does not parse, is
// "" as before this check: the write replaces it, and `admin restore` and
// accept-loss refuse a damaged one on their own. The signature is not checked
// (only counts and the head are compared): a witness written before a key change
// still counts what it certified. A database error is returned, and the caller
// leaves the file alone.
func (c *KeyorixCore) auditWitnessAboveDatabase(ctx context.Context, cp *models.AuditCheckpoint, b auditSealBinding) (string, error) {
	w, wb, _, found, err := c.readAuditWitness()
	if err != nil || !found {
		return "", nil
	}
	path := c.auditHighWaterWitnessPath
	switch {
	case wb.N > b.N:
		return fmt.Sprintf("the host's high-water witness file %s was written after %d accepted audit loss(es), the database's high-water mark after %d: "+
			"the database was replaced by an older copy (or the witness file was altered); the witness is left in place",
			path, wb.N, b.N), nil
	case wb.N < b.N:
		return "", nil
	case w.ChainedEvents > cp.ChainedEvents:
		return fmt.Sprintf("the host's high-water witness file %s certifies %d events through #%d, the database only %d through #%d: "+
			"the database was replaced by an older copy (or the witness file was altered); the witness is left in place",
			path, w.ChainedEvents, w.HeadID, cp.ChainedEvents, cp.HeadID), nil
	case w.HeadID == 0:
		return "", nil
	}
	hash, found, err := c.storage.AuditEntryHashByID(ctx, w.HeadID)
	if err != nil {
		return "", fmt.Errorf("read audit event #%d, the head the witness file certified: %w", w.HeadID, err)
	}
	if found && hash != w.HeadHash {
		return fmt.Sprintf("audit event #%d, the head the host's high-water witness file %s certified, now has a different hash: "+
			"the database was replaced by an older copy and grew again (or the witness file was altered); the witness is left in place",
			w.HeadID, path), nil
	}
	return "", nil
}

// auditWitnessAgrees reports whether the host's witness file no longer
// certifies more than the database: auditWitnessAboveDatabase finds nothing
// against the latest checkpoint under the current seal list. Only then may a
// passing full verification clear a witness failure (clearAuditVerifyMarkers):
// a clean walk proves the rows, not that the database is the newest copy. A
// missing witness agrees, as the checkpoint write treats it (it is replaced).
// A database error, or a witness with no checkpoint to compare, does not.
func (c *KeyorixCore) auditWitnessAgrees(ctx context.Context) bool {
	if _, _, _, found, err := c.readAuditWitness(); err != nil || !found {
		return err == nil
	}
	if _, err := c.loadAuditSeals(ctx); err != nil {
		log.Printf("audit witness: read the seal record to compare the witness file: %v", err)
		return false
	}
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil || cp == nil {
		return false
	}
	why, err := c.auditWitnessAboveDatabase(ctx, cp, c.sealBinding())
	if err != nil {
		log.Printf("audit witness: compare the witness file with the database: %v", err)
		return false
	}
	return why == ""
}

// mirrorAuditWitness writes val, the mark cp under b that the database now
// holds, to the witness file unless auditWitnessAboveDatabase refuses. A
// refusal is kept in auditWitnessRefused for the checkpoint caller to record
// (recordAuditWitnessRefusal); every other outcome clears it, so it always
// describes the latest checkpoint write. Best effort as before: a failure only
// weakens this host's own rollback detection, and is logged.
func (c *KeyorixCore) mirrorAuditWitness(ctx context.Context, cp *models.AuditCheckpoint, b auditSealBinding, val string) {
	why, err := c.auditWitnessAboveDatabase(ctx, cp, b)
	switch {
	case err != nil:
		c.auditWitnessRefused.Store(nil)
		log.Printf("audit high-water: rollback-protection witness file %q not updated: %v", c.auditHighWaterWitnessPath, err)
	case why != "":
		c.auditWitnessRefused.Store(&why)
		log.Printf("SECURITY: audit high-water: %s", why)
	default:
		c.auditWitnessRefused.Store(nil)
		if werr := writeFileAtomic0600(c.auditHighWaterWitnessPath, []byte(val)); werr != nil {
			log.Printf("audit high-water: failed to update rollback-protection witness file %q: %v",
				c.auditHighWaterWitnessPath, werr)
		}
	}
}

// takeAuditWitnessRefusal returns and clears the refusal of the last
// checkpoint write ("" when there was none).
func (c *KeyorixCore) takeAuditWitnessRefusal() string {
	if why := c.auditWitnessRefused.Swap(nil); why != nil {
		return *why
	}
	return ""
}

// recordAuditWitnessRefusal records the refusal of the checkpoint write that
// just ran as a sticky verification failure, as WriteAuditCheckpoint records a
// refused checkpoint: the status reads broken and a
// system.audit_chain_verification_failed event is appended. Runs after the
// audit-checkpoint lock is released.
func (c *KeyorixCore) recordAuditWitnessRefusal(ctx context.Context) {
	why := c.takeAuditWitnessRefusal()
	if why == "" {
		return
	}
	if err := c.updateAuditVerifyState(ctx, func(st *auditVerifyState) *auditVerifyFailure {
		return recordAuditVerifyFailure(st, c.now(), auditWitnessSource, nil, why)
	}); err != nil {
		log.Printf("SECURITY: audit witness refusal could not be recorded in the verification state: %v", err)
	}
}
