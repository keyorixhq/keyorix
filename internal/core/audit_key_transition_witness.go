// audit_key_transition_witness.go — the host witness after a key change
// (#6114). resignCarriedHighWater mirrors the re-signed mark into the witness
// file after its compare-and-set, best effort like every mark write. Once the
// mark carries the new key that step has nothing left to do, so a witness
// write that failed (or a crash between the compare-and-set and the write)
// would leave the witness under the old key for good, and `verify-audit` with
// the new key alone reads INDETERMINATE although the key-rotation runbook says
// VALID. MirrorAuditWitnessAfterKeyChange closes that: rotate-kek and
// migrate-provider run it after the completion, and the server at every start
// once the witness path is wired, so the mark is mirrored again while the
// witness still claims the transition's old key version.
package core

import (
	"context"
	"fmt"
)

// MirrorAuditWitnessAfterKeyChange mirrors the current high-water mark into
// the host witness file when the witness still claims the old key version of
// the latest key transition (see mirrorCarriedWitness). The server calls it
// once the witness path is wired, since CompleteAuditKeyTransition runs at
// start before that. It reports whether the witness was rewritten; an error
// means the witness still claims the old key after the attempt.
func (c *KeyorixCore) MirrorAuditWitnessAfterKeyChange(ctx context.Context) (bool, error) {
	if c.auditHighWaterWitnessPath == "" || !c.AuditCheckpointsAvailable() {
		return false, nil
	}
	var did bool
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		recs, found, perr, err := c.loadAuditKeyTransitions(ctx)
		if err != nil || !found || perr != nil {
			return err
		}
		t := recs[len(recs)-1]
		if t.NewKID != c.auditCkptKeyVersion {
			return nil
		}
		seals, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if seals.problem != "" {
			return nil
		}
		// Only this run's refusal is recorded below.
		c.auditWitnessRefused.Store(nil)
		did, err = c.mirrorCarriedWitness(ctx, t)
		return err
	})
	c.recordAuditWitnessRefusal(ctx)
	return did, err
}

// mirrorCarriedWitness rewrites the witness with the stored mark when the
// witness claims t's old key version and the mark authenticates under the
// current key (the one t moved to). mirrorAuditWitness keeps its refusal of a
// witness that certifies more than the database, so this never lowers what
// the witness certifies; a missing or unreadable witness is left to the
// checkpoint write and verify-audit, as before. The caller holds the
// audit-checkpoint lock and has loaded the seal list. It returns an error when
// the witness was not refused and still claims the old key afterwards (the
// write failed).
func (c *KeyorixCore) mirrorCarriedWitness(ctx context.Context, t *auditKeyTransition) (bool, error) {
	if c.auditHighWaterWitnessPath == "" {
		return false, nil
	}
	w, _, _, found, err := c.readAuditWitness()
	if err != nil || !found || w.KeyVersion != t.OldKID {
		return false, nil
	}
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
	if err != nil || !ok || !c.auditHighWaterAuthentic(val) {
		return false, err
	}
	hw, bind, _, parsed := parseAuditHighWaterSealed(val)
	if !parsed {
		return false, nil
	}
	c.mirrorAuditWitness(ctx, hw, bind, val)
	if w, _, _, found, err := c.readAuditWitness(); err == nil && found && w.KeyVersion == c.auditCkptKeyVersion {
		return true, nil
	}
	if why := c.auditWitnessRefused.Load(); why != nil {
		return false, nil
	}
	return false, fmt.Errorf("the host's high-water witness file %s still claims the old checkpoint key version %q after key transition #%d: "+
		"`verify-audit` with the new key alone reads INDETERMINATE until it is rewritten (the server retries at its next start; until then pass the old key with --previous-checkpoint-key-file)",
		c.auditHighWaterWitnessPath, t.OldKID, t.Seq)
}
