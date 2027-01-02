package core

import (
	"context"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CheckAuditWitnessAtStart compares the host's high-water witness file with
// the database once, when the server starts and before it serves requests.
// It is the comparison every checkpoint write makes before it mirrors the
// mark into the witness (auditWitnessAboveDatabase), run against the latest
// checkpoint the database holds instead of the one about to be written.
//
// Before, the server compared only at its next checkpoint write, one
// schedule interval (24 h by default) after the start. A database that came
// back behind its witness (a copy of the file put back, or committed
// transactions that SQLite dropped because the write-ahead log was damaged)
// served requests as if nothing had happened until then.
//
// A refusal has the checkpoint write's outcome: the SECURITY line, a sticky
// verification failure with source "witness" (the failure gauge reads 1, the
// trail status reads broken, a system.audit_chain_verification_failed event
// is appended) and the witness left in place. Nothing else changes: no
// checkpoint is written here and requests are served as before. It returns
// the refusal ("" when there is none).
//
// The cost is the witness file, the seal record, the latest checkpoint and
// the one audit row the witness names as its head: no walk of the chain.
//
// Nothing is compared, as at the checkpoint write, when there is no witness
// path (PostgreSQL) or no checkpoint key, when the witness is missing (a new
// install) or does not parse (the next checkpoint replaces it; logged), or
// when the seal record is untrusted (its own verification failure covers the
// trail). A database without a checkpoint counts as one that certifies
// nothing.
func (c *KeyorixCore) CheckAuditWitnessAtStart(ctx context.Context) (string, error) {
	if c.auditHighWaterWitnessPath == "" || !c.AuditCheckpointsAvailable() {
		return "", nil
	}
	if _, _, _, found, err := c.readAuditWitness(); err != nil || !found {
		if err != nil {
			log.Printf("WARNING: audit high-water: the rollback-protection witness file cannot be read, so it was not compared with the database at start: %v (the next checkpoint replaces it)", err)
		}
		return "", nil
	}
	var why string
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		seals, err := c.loadAuditSeals(ctx)
		if err != nil {
			return fmt.Errorf("read the seal record: %w", err)
		}
		if seals.problem != "" {
			return nil
		}
		cp, err := c.storage.LatestAuditCheckpoint(ctx)
		if err != nil {
			return fmt.Errorf("read the latest audit checkpoint: %w", err)
		}
		if cp == nil {
			cp = &models.AuditCheckpoint{}
		}
		why, err = c.auditWitnessAboveDatabase(ctx, cp, c.sealBinding())
		return err
	})
	if err != nil {
		return "", fmt.Errorf("compare the rollback-protection witness file with the database at start: %w", err)
	}
	if why == "" {
		return "", nil
	}
	c.auditWitnessRefused.Store(&why)
	log.Printf("SECURITY: audit high-water at start: %s. Changes committed since the witness was written may be gone "+
		"(a damaged SQLite write-ahead log drops them as well): do not trust revocations, deletions and role changes made since then "+
		"until the trail is compared with the SIEM copy or the audit anchors, and rotate what they protected (runbook: audit trail BROKEN)", why)
	c.recordAuditWitnessRefusal(ctx)
	return why, nil
}
