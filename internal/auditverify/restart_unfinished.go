package auditverify

// The offline twin of internal/core's unfinished-restart verdict (ADR-134
// §4.4, auditRestartUnfinishedProblem / auditRestartMissingProblem in
// internal/core/audit_seal_restart_apply.go; this package must not import
// internal/core, so the two are held equal by the differential test
// internal/core/audit_restart_unfinished_offline_test.go). A segment
// restart whose newest record is written but whose step 4 (the verification
// state's accepted entry naming the record) is not reads BROKEN, naming the
// `restart-chain --resume-seal <digest>` that completes it, so an operator who
// lost the failed command's output gets the digest from `verify-audit` (#6169).
//
// Narrower than the online walk on purpose: the diagnosis is made only from a
// verification state row that is present, authenticates under the supplied key
// and records no discontinuity. A missing, garbled or discontinued row keeps
// the reason checkVerifyState gives it (the online walk also reads a missing
// row as unfinished, #6098): telling the operator to resume there would let a
// database writer turn a removed row into a quiet re-certification.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// auditRestartCompletedEvent is the in-chain event the restart command
// appends when it finished (internal/core.auditRestartCompletedEvent).
const auditRestartCompletedEvent = "system.audit_chain_restart_completed"

// restartUnfinishedProblem is internal/core's auditRestartMissingProblem: the
// verdict on a verification state that lacks restart seq's step-4 entry. done
// is the restart's completion event (0 = none).
func restartUnfinishedProblem(seq int, digest string, done uint64) string {
	if done == 0 {
		return fmt.Sprintf("segment restart #%d is unfinished: run admin audit restart-chain --resume-seal %s", seq, digest)
	}
	return fmt.Sprintf("segment restart #%d (record %s) completed at audit event #%d, but the persisted verification state does not carry it (an older row put back over the completed restart, or the row removed): find out who restored it, then run admin audit restart-chain --resume-seal %s to certify it again",
		seq, digest, done, digest)
}

// restartStateRow is the part of the verification state row this check reads.
type restartStateRow struct {
	Accepted      []restartAccepted `json:"accepted"`
	Discontinuity json.RawMessage   `json:"discontinuity"`
}

// restartAccepted is one accepted entry (internal/core.AuditSealAccepted).
type restartAccepted struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// checkRestartUnfinished makes the BROKEN verdict of an unfinished restart
// name the record's --resume-seal digest. It runs whatever an earlier check
// found (a stopped restart usually fails the high-water check first): the
// diagnosis leads and the earlier reason follows it in parentheses. Only with
// the key and an authenticated seal record whose newest record is a restart.
func checkRestartUnfinished(ctx context.Context, db *DB, opts Options, result *Result) error {
	n := len(result.sealRecs)
	if n == 0 || !result.sealRecs[n-1].IsRestart() || len(opts.CheckpointKey) == 0 {
		return nil
	}
	last := result.sealRecs[n-1]
	digest := last.Digest()
	val, found, err := db.GetSystemMetadata(ctx, auditVerifyStateKey)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	payload, sig, ok := decodeVerifyState(val)
	authentic := ok && (verifyStateMACValid(payload, sig, opts.CheckpointKey) || carriedByKeyTransition(result, val))
	var row restartStateRow
	if !authentic || json.Unmarshal(payload, &row) != nil || (len(row.Discontinuity) > 0 && string(row.Discontinuity) != "null") {
		return nil
	}
	if slices.ContainsFunc(row.Accepted, func(a restartAccepted) bool {
		return a.Kind == SealKindRestart && strings.Contains(a.Reason, "(record "+digest+")")
	}) {
		return nil
	}
	done, err := restartCompletedAt(ctx, db, digest)
	if err != nil {
		return err
	}
	why := restartUnfinishedProblem(last.Seq, digest, done)
	if result.Verdict == VerdictBroken {
		result.Reason, result.ReasonCode = why+" ("+result.Reason+")", ""
		return nil
	}
	result.escalate(VerdictBroken, why)
	return nil
}

// restartCompletedAt is the newest auditRestartCompletedEvent naming digest,
// or 0 (internal/core.auditRestartCompletedAt). A second pass over the rows,
// run only for an unfinished restart.
func restartCompletedAt(ctx context.Context, db *DB, digest string) (uint64, error) {
	var id, after uint64
	for {
		rows, err := db.StreamAuditEvents(ctx, after, 1000)
		if err != nil {
			return 0, fmt.Errorf("read the segment restart completion events: %w", err)
		}
		if len(rows) == 0 {
			return id, nil
		}
		for _, e := range rows {
			if e.EventType == auditRestartCompletedEvent {
				if m := sealEventDigestRE.FindStringSubmatch(e.Description); m != nil && m[1] == digest {
					id = max(id, e.ID)
				}
			}
			after = e.ID
		}
	}
}
