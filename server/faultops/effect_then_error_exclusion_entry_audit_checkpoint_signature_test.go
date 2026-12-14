// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"
)

func init() {
	// FAULTOPS-COVERAGE-2 (#5335): the on-demand audit checkpoint signs the chain head, and
	// the head hash covers the audit rows' timestamps, so the stored signature (the
	// audit_checkpoints.Signature column and the signature inside the
	// audit_checkpoint_highwater system_metadata value) differs between any two runs, a
	// fault run that fully committed and its fault-free reference included. Byte equality of
	// that one value therefore cannot tell a mixed state from a complete one, and without the
	// exclusion oracle (d) reports every lost acknowledgement of the checkpoint commit as a
	// partial commit (observed: the two rows differ ONLY in the signature, head id and chained
	// event count equal). The columns are stripped from the comparison; acceptState pins the
	// rest: every other system_metadata row is exactly the pre-fault one, and the checkpoint
	// table is the pre-fault rows plus at most one new row, so a half-written pair (a
	// checkpoint without its high-water mark, or the reverse) is still reported by (d).
	cols := map[string][]string{
		"AuditCheckpoint": {"Signature", "KeyVersion"}, // each world derives its own key, so the version differs too
		"SystemMetadata":  {"Value"},
	}
	for _, op := range []string{restAuditCheckpointKey, grpcAuditCheckpointKey} {
		for _, method := range []string{"WithAuditCheckpointLock", "WithTransaction"} {
			registerEffectThenErrorExclusion("audit_checkpoint_signature_"+method+"_"+op, effectThenErrorExclusion{
				op: op, method: method, columns: cols, acceptState: auditCheckpointPairIntact,
			})
		}
	}
}

const auditCheckpointHighwaterKey = `"Key":"audit_checkpoint_highwater"`

// auditCheckpointPairIntact accepts a state where the checkpoint row and its high-water
// mark are both new or both pre-fault: the only system_metadata row allowed to change is
// the high-water one, and it changes exactly when a checkpoint row was added.
func auditCheckpointPairIntact(before, after dbSnapshot) string {
	other := func(rows []string) []string {
		var out []string
		for _, r := range rows {
			if !strings.Contains(r, auditCheckpointHighwaterKey) {
				out = append(out, r)
			}
		}
		return out
	}
	hasHighwater := func(rows []string) bool {
		for _, r := range rows {
			if strings.Contains(r, auditCheckpointHighwaterKey) {
				return true
			}
		}
		return false
	}
	bm, am := before.Tables["SystemMetadata"].Rows, after.Tables["SystemMetadata"].Rows
	if d := multisetMinus(other(am), other(bm)); len(d) > 0 {
		return fmt.Sprintf("system_metadata row(s) other than the high-water mark were added or changed: %v", d)
	}
	if d := multisetMinus(other(bm), other(am)); len(d) > 0 {
		return fmt.Sprintf("system_metadata row(s) other than the high-water mark are gone: %v", d)
	}
	bc, ac := before.Tables["AuditCheckpoint"].Rows, after.Tables["AuditCheckpoint"].Rows
	if gone := multisetMinus(bc, ac); len(gone) > 0 && len(ac) < len(bc) {
		return fmt.Sprintf("%d checkpoint row(s) of the pre-fault state are gone", len(gone))
	}
	added := len(ac) - len(bc)
	if added < 0 || added > 1 {
		return fmt.Sprintf("%d checkpoint rows added, at most one is expected", added)
	}
	if added == 1 && !hasHighwater(am) {
		return "a checkpoint row was written without its high-water mark"
	}
	if added == 0 && hasHighwater(am) != hasHighwater(bm) {
		return "the high-water mark changed existence without a checkpoint row"
	}
	return ""
}
