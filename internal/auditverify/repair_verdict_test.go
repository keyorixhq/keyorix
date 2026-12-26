package auditverify

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerdictOrder_RepairedBetweenValidAndSealed: VALID < REPAIRED < SEALED <
// RESTARTED < INDETERMINATE < BROKEN (ADR draft §5.4, ADR-134 §6.2), whatever
// order the checks escalate in, and each verdict has its own exit code
// (REPAIRED 5, RESTARTED 7, never 0 or 4).
func TestVerdictOrder_RepairedBetweenValidAndSealed(t *testing.T) {
	order := []Verdict{VerdictValid, VerdictRepaired, VerdictSealed, VerdictRestarted, VerdictIndeterminate, VerdictBroken}
	for i := range order {
		for j := range order {
			r := &Result{Verdict: VerdictValid}
			r.escalate(order[i], "first")
			r.escalate(order[j], "second")
			assert.Equal(t, order[max(i, j)], r.Verdict, "%s then %s", order[i], order[j])
		}
	}
	exit := map[Verdict]int{}
	for _, v := range order {
		exit[v] = (&Result{Verdict: v}).ExitCode()
	}
	assert.Equal(t, map[Verdict]int{VerdictValid: 0, VerdictBroken: 1, VerdictIndeterminate: 2, VerdictSealed: 4, VerdictRepaired: 5, VerdictRestarted: 7}, exit)
	assert.Len(t, verdictRank, len(order), "every verdict is ranked")
}

// repairLine encodes one v 2 repair record (placeholder MAC: ParseSeals does
// not check it).
func repairLine(t *testing.T, edit func(s *Seal)) string {
	t.Helper()
	modified := []byte(`{"id":5,"event_type":"secret.read","description":"forged"}`)
	sum := sha256.Sum256(modified)
	h := hex.EncodeToString(sum[:])
	s := &Seal{V: 2, Seq: 1, Kind: SealKindRepair, Operator: "ops", Approver: "sec", Rows: []SealRepairRow{{ID: 5, CertifiedHash: h,
		PinSource: "signed checkpoint #1", ModifiedDigest: h, ModifiedRow: modified, OriginalSourceDigest: h}}}
	if edit != nil {
		edit(s)
	}
	payload, err := json.Marshal(s)
	require.NoError(t, err)
	return "aseal-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1fv1\x1f00"
}

// TestParseSeals_RepairRecordShape: the v 2 shape rules both verifiers apply
// (internal/core.auditRepairShapeValid): a well-formed repair parses; a v 2
// record without the repair kind, without rows, with one person in both roles,
// with a modified-bytes digest that does not match, with rows out of order, or
// with a loss in it is malformed; so is a v 1 record carrying repair fields,
// and any other version.
func TestParseSeals_RepairRecordShape(t *testing.T) {
	recs, err := ParseSeals(repairLine(t, nil))
	require.NoError(t, err)
	require.Len(t, recs, 1)
	assert.True(t, recs[0].IsRepair())

	bad := map[string]func(s *Seal){
		"no kind":            func(s *Seal) { s.Kind = "" },
		"other kind":         func(s *Seal) { s.Kind = "loss" },
		"no rows":            func(s *Seal) { s.Rows = nil },
		"same person":        func(s *Seal) { s.Approver = "OPS" },
		"no approver":        func(s *Seal) { s.Approver = "" },
		"digest mismatch":    func(s *Seal) { s.Rows[0].ModifiedDigest = s.Rows[0].ModifiedDigest[:63] + "0" },
		"bytes name another": func(s *Seal) { s.Rows[0].ID = 6 },
		"short hash":         func(s *Seal) { s.Rows[0].CertifiedHash = "abc" },
		"upper-case hash": func(s *Seal) {
			s.Rows[0].CertifiedHash = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
		},
		"rows out of order": func(s *Seal) { s.Rows = append(s.Rows, s.Rows[0]) },
		"with a gap":        func(s *Seal) { s.Gaps = []SealGap{{LastGoodID: 1, ResumeID: 3, ResumeHash: "h"}} },
		"v1 with rows":      func(s *Seal) { s.V = 1; s.Gaps = []SealGap{{LastGoodID: 1, ResumeID: 3, ResumeHash: "h"}} },
		"v3":                func(s *Seal) { s.V = 3 },
	}
	for name, edit := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSeals(repairLine(t, edit))
			require.ErrorIs(t, err, errSealMalformed)
		})
	}
}
