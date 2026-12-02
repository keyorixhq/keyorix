package auditverify

import (
	"context"
	"fmt"
)

// ReasonCodeCheckpointKeySuperseded marks an INDETERMINATE run whose supplied
// checkpoint key was replaced by rotate-kek (or migrate-provider): the current
// audit state is signed under a later key version, so this key cannot
// authenticate it. Not a tamper finding and not a pass (exit 2). The fix is to
// re-export the checkpoint key and verify with it (#4922).
const ReasonCodeCheckpointKeySuperseded = "checkpoint_key_superseded"

// supersededKey is the proof that the supplied checkpoint key belongs to an
// earlier key epoch than the one the high-water mark claims.
type supersededKey struct {
	supplied, current string
	seq               int
}

func (s *supersededKey) reason() string {
	return fmt.Sprintf("the supplied checkpoint key is superseded: it is key version %q, which key transition #%d "+
		"(rotate-kek or migrate-provider) replaced with %q, the version the high-water mark is signed under, so this key "+
		"cannot authenticate the current audit state — not a tamper finding and not a pass; re-export the checkpoint key "+
		"(admin audit export-checkpoint-key) and verify with it, passing this key as --previous-checkpoint-key-file. "+
		"If the key was exported after the last rotate-kek, treat this as tampering",
		s.supplied, s.seq, s.current)
}

// supersededCheckpointKey decides, for a high-water mark claiming key version
// claimed that failed its signature under key, whether key is provably an
// earlier epoch's key rather than the right key facing a tampered mark. It
// returns nil (the caller reports BROKEN) unless every condition holds:
//
//   - a key transition record's old-key MAC verifies under key, so key itself
//     signed "version OldKID is replaced by NewKID" (a DB-only actor cannot
//     forge that MAC); the last such record is used;
//   - claimed is not that record's old version, and is the new version of the
//     latest record (the claim agrees with the records' current epoch);
//   - no later record rotates back to key's version (v1 -> v2 -> v1 leaves the
//     v1 key current);
//   - the latest checkpoint, if any, does not verify under key: a checkpoint
//     the key still signs means the key is in use.
//
// What this does not rule out, stated so nobody reads more into it: a DB-write
// actor can still reach this outcome with the current key by replaying a record
// that key signed in an earlier rotation away from it (an aborted rotate-kek's
// pending record, or a rotate-back whose later records were deleted along with
// the checkpoints the key signed since). The outcome is then INDETERMINATE
// (exit 2), never VALID, and the reason tells an operator holding a freshly
// exported key to treat it as tampering.
func supersededCheckpointKey(ctx context.Context, db *DB, key []byte, claimed string, cp *Checkpoint, seals sealBinding) (*supersededKey, error) {
	val, found, err := db.GetSystemMetadata(ctx, auditKeyTransitionsKey)
	if err != nil || !found {
		return nil, err
	}
	recs, perr := ParseKeyTransitions(val)
	if perr != nil {
		return nil, nil
	}
	i := len(recs) - 1
	for i >= 0 && !recs[i].OldMACValid(key) {
		i--
	}
	if i < 0 {
		return nil, nil
	}
	supplied, current := recs[i].OldKID, recs[len(recs)-1].NewKID
	if claimed == supplied || claimed != current {
		return nil, nil
	}
	for _, r := range recs[i+1:] {
		if r.NewKID == supplied {
			return nil, nil
		}
	}
	if cp != nil && CheckpointSignatureValid(cp.bound(seals), key) {
		return nil, nil
	}
	return &supersededKey{supplied: supplied, current: current, seq: recs[i].Seq}, nil
}
