package auditverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// ReasonCodeCheckpointKeySuperseded marks an INDETERMINATE run whose supplied
// checkpoint key was replaced by rotate-kek (or migrate-provider): the current
// audit state is signed under a later key version, so this key cannot
// authenticate it. What the key itself certified when it was replaced was
// checked and holds; nothing after that is proven, so not a pass (exit 2).
// The fix is to re-export the checkpoint key and verify with it (#4922).
const ReasonCodeCheckpointKeySuperseded = "checkpoint_key_superseded"

// supersededKey is the proof that the supplied checkpoint key belongs to an
// earlier key epoch than the one the high-water mark claims.
type supersededKey struct {
	supplied, current string
	seq               int
	// headID is the last event the replacing transition certified under the
	// supplied key (0: the chain was empty then).
	headID uint64
}

func (s *supersededKey) reason() string {
	return fmt.Sprintf("the supplied checkpoint key is superseded: it is key version %q, which key transition #%d "+
		"(rotate-kek or migrate-provider) replaced with %q, the version the high-water mark is signed under. No tamper "+
		"was found in what this key can authenticate, through event #%d (what that transition certified under this key); "+
		"it cannot authenticate anything after it, so this is not a pass; re-export the checkpoint key "+
		"(admin audit export-checkpoint-key) and verify with it, passing this key as --previous-checkpoint-key-file. "+
		"If the key was exported after the last rotate-kek, treat this as tampering",
		s.supplied, s.seq, s.current, s.headID)
}

// supersededCheckpointKey decides, for a high-water mark claiming key version
// claimed that failed its signature under key, whether key is provably an
// earlier epoch's key rather than the right key facing a tampered mark. It
// returns nil (the caller reports the mark as tampered) unless every
// condition holds:
//
//   - a key transition record's old-key MAC verifies under key, so key itself
//     signed "version OldKID is replaced by NewKID" (a DB-only actor cannot
//     forge that MAC); the last such record is used;
//   - claimed is not that record's old version, and is the new version of the
//     latest record (the claim agrees with the records' current epoch);
//   - no later record rotates back to key's version (v1 -> v2 -> v1 leaves the
//     v1 key current);
//   - a checkpoint after the one that record names exists (completing the
//     transition writes one under the new key; a pending record has none),
//     and none of them verifies under key: a checkpoint the key signed since
//     means the key is still in use, so every one it signed must be gone.
//
// Once the record qualifies, what it carries under key's MAC is enforced as
// it would be under the current key, and a failure escalates BROKEN on result
// (the returned value is then nil): the chain was valid when the key changed,
// the trail is not below the count it certified, its head is still there with
// its hash, and the checkpoint it names is still there, byte for byte.
//
// What this does not rule out, stated so nobody reads more into it: a DB-write
// actor holding a record the current key signed in an earlier rotation away
// from it (an aborted rotate-kek's pending record, or a rotate-back whose later
// records were deleted) who also deletes or breaks every checkpoint that key
// signed since can make changes AFTER that record's head read INDETERMINATE
// (exit 2) rather than BROKEN. Never VALID, and the reason tells an operator
// holding a freshly exported key to treat it as tampering.
func supersededCheckpointKey(ctx context.Context, db *DB, key []byte, claimed string, result *Result) (*supersededKey, error) {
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
	rec := recs[i]
	supplied, current := rec.OldKID, recs[len(recs)-1].NewKID
	if claimed == supplied || claimed != current {
		return nil, nil
	}
	for _, r := range recs[i+1:] {
		if r.NewKID == supplied {
			return nil, nil
		}
	}
	if later, signed, err := checkpointsAfter(ctx, db, key, rec.CheckpointID, result.sealRecs); err != nil || !later || signed {
		return nil, err
	}
	if broken, err := supersededRecordBroken(ctx, db, result, rec); err != nil || broken {
		return nil, err
	}
	return &supersededKey{supplied: supplied, current: current, seq: rec.Seq, headID: rec.HeadID}, nil
}

// checkpointsAfter reports whether any checkpoint with id > afterID exists
// (later) and whether one of them verifies under key (signed), bound to no
// seals or to any prefix of the seal list (the list as it stood when signed).
func checkpointsAfter(ctx context.Context, db *DB, key []byte, afterID uint64, seals []*Seal) (later, signed bool, err error) {
	for id := afterID; ; {
		cp, err := db.NextCheckpointAfter(ctx, id)
		if err != nil || cp == nil {
			return later, false, err
		}
		later = true
		for k := len(seals); k >= 0; k-- {
			if CheckpointSignatureValid(cp.bound(sealBindingOf(seals[:k])), key) {
				return true, true, nil
			}
		}
		id = cp.ID
	}
}

// supersededRecordBroken enforces what rec, authenticated by the supplied
// key's old-key MAC, certified when that key was replaced. It escalates
// BROKEN and returns true on the first failure.
func supersededRecordBroken(ctx context.Context, db *DB, result *Result, rec *KeyTransition) (bool, error) {
	if !rec.ChainValid {
		result.escalate(VerdictBroken, fmt.Sprintf("the audit chain was not valid when key transition #%d replaced the supplied "+
			"checkpoint key (version %q), as recorded under that key's signature: %s", rec.Seq, rec.OldKID, rec.Reason))
		return true, nil
	}
	// A retention gap this key cannot authenticate (the anchor was re-signed
	// under the new key) leaves the purged count unknown, and a head below the
	// first surviving row may have been purged; buildNotProven says so.
	unauthGap := result.RetentionGap.Present && !result.RetentionGap.Authenticated
	if !unauthGap && result.ChainedEvents+result.PurgedEvents < rec.Certified {
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit trail truncated below what key transition #%d certified under the supplied checkpoint key: %d events were certified, only %s",
			rec.Seq, rec.Certified, describeCount(result.ChainedEvents, result.PurgedEvents, "remain")))
		return true, nil
	}
	if rec.HeadID != 0 {
		hash, found, err := db.AuditEntryHashByID(ctx, rec.HeadID)
		if err != nil {
			return false, err
		}
		purged := !found && ((result.retentionAnchorRowID != 0 && rec.HeadID < result.retentionAnchorRowID) ||
			(unauthGap && rec.HeadID < result.RetentionGap.RowID))
		if !purged && (!found || hash != rec.HeadHash) {
			result.escalate(VerdictBroken, fmt.Sprintf("audit event #%d, the head key transition #%d certified under the supplied "+
				"checkpoint key, is missing or was rewritten", rec.HeadID, rec.Seq))
			return true, nil
		}
	}
	if rec.CheckpointID != 0 {
		cp, err := db.CheckpointByID(ctx, rec.CheckpointID)
		if err != nil {
			return false, err
		}
		if cp == nil {
			result.escalate(VerdictBroken, fmt.Sprintf("audit checkpoint #%d, which key transition #%d recorded under the supplied "+
				"checkpoint key, is missing", rec.CheckpointID, rec.Seq))
			return true, nil
		}
		// The digest covers the signed fields and the signature, so a match is
		// the checkpoint the key had signed; no seal binding is needed.
		sum := sha256.Sum256([]byte(checkpointCanonical(cp) + "\x00" + cp.Signature))
		if hex.EncodeToString(sum[:]) != rec.Checkpoint {
			result.escalate(VerdictBroken, fmt.Sprintf("audit checkpoint #%d differs from the one key transition #%d recorded", cp.ID, rec.Seq))
			return true, nil
		}
	}
	return false, nil
}
