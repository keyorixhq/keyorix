package auditverify

import (
	"context"
	"fmt"
)

// checkWitness compares the database with the high-water mark the host's
// witness file certifies (opts.WitnessPath, SQLite only): a copy of the
// database file from before carries its own older mark, which every check on
// the database alone accepts (129-C11). Runs only with a checkpoint key, after
// enforceCheckpoint, on a verdict that is not yet BROKEN.
//
// BROKEN when the witness, authenticated under the checkpoint key or an
// earlier one, was written after more accepted audit losses than the database
// holds, under a different seal list, or certifies more events than the
// database still counts, or when the row it names as the head is missing (and
// not purged) or carries another hash (SQLite reuses the ids of the rows the
// old copy lacks, so a rolled-back chain that grew again shows there).
// INDETERMINATE when the file cannot be read or authenticated. No file: no
// check (a fresh install, or a host that never ran a checkpoint).
func checkWitness(ctx context.Context, db *DB, opts Options, result *Result) error {
	if opts.WitnessPath == "" || len(opts.CheckpointKey) == 0 {
		return nil
	}
	w, sig, found, err := ReadWitness(opts.WitnessPath)
	if err != nil {
		result.escalate(VerdictIndeterminate, fmt.Sprintf("the host's high-water witness file could not be read: %v", err))
		return nil
	}
	if !found {
		return nil
	}
	authenticated := HighWaterSigMatches(w, sig, opts.CheckpointKey)
	for _, k := range opts.PreviousCheckpointKeys {
		authenticated = authenticated || HighWaterSigMatches(w, sig, k)
	}
	if !authenticated {
		result.escalate(VerdictIndeterminate, fmt.Sprintf(
			"the host's high-water witness file %s does not verify under the supplied checkpoint key(s) (claims key version %q): "+
				"the database could not be compared with it -- pass the key that signed it with --previous-checkpoint-key-file, "+
				"or the file was altered", opts.WitnessPath, w.KeyVersion))
		return nil
	}

	const rolledBack = "the database was replaced by an older copy of itself (or the witness file was altered)"
	switch {
	case w.DeploymentID != "" && w.DeploymentID != result.seals.DeploymentID:
		// A witness written before the binding is older than the database.
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the host's high-water witness file %s is bound to deployment %s, the database to %s: "+
				"the database is another deployment's, or an older copy from before the binding",
			opts.WitnessPath, DeploymentFingerprint(w.DeploymentID), DeploymentFingerprint(result.seals.DeploymentID)))
		return nil
	case w.Seals > result.seals.N:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the host's high-water witness file %s was written after %d accepted audit loss(es), the database holds %d: %s",
			opts.WitnessPath, w.Seals, result.seals.N, rolledBack))
		return nil
	case w.Seals < result.seals.N:
		return nil // the database is newer by seal order
	case w.SealDigest != result.seals.Digest:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the host's high-water witness file %s was written under another audit seal list than the database holds: %s",
			opts.WitnessPath, rolledBack))
		return nil
	case result.ChainedEvents+result.PurgedEvents < w.ChainedEvents:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the host's high-water witness file %s certifies %d events through #%d, the database %s: %s",
			opts.WitnessPath, w.ChainedEvents, w.HeadID, describeCount(result.ChainedEvents, result.PurgedEvents, "remain"), rolledBack))
		return nil
	case w.HeadID == 0:
		return nil
	}
	hash, found, err := db.AuditEntryHashByID(ctx, w.HeadID)
	if err != nil {
		return err
	}
	// As enforceCheckpoint: a head below the authenticated retention anchor's
	// first surviving row was purged, not lost.
	purgedHead := result.retentionAnchorRowID != 0 && w.HeadID < result.retentionAnchorRowID
	switch {
	case !found && !purgedHead:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit event #%d, the head the host's high-water witness file %s certifies, is missing: %s",
			w.HeadID, opts.WitnessPath, rolledBack))
	case found && hash != w.HeadHash:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit event #%d, the head the host's high-water witness file %s certifies, has another hash: "+
				"the database was replaced by an older copy of itself and grew again (or the witness file was altered)",
			w.HeadID, opts.WitnessPath))
	}
	return nil
}
