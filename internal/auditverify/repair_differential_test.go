package auditverify_test

// Online and offline verifiers over databases with a repaired audit row (ADR
// draft docs/adr-draft-audit-modified-row-repair.md, option B; #4824). Every
// fixture is a real chain with one row modified after it was written, repaired
// through internal/core.ApplyAuditRowRepair (the write sequence `admin audit
// repair-row` will call), on SQLite and, with KEYORIX_TEST_PG_DSN, PostgreSQL.
// Both verifiers must agree: REPAIRED (exit 5, online "repaired") for an intact
// repair, SEALED when a loss was accepted as well, BROKEN for every tamper.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// repairSourceDigest stands for the SHA-256 of the backup the original was
// taken from.
const repairSourceDigest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

// repairEnv is one backend: the gorm handle, the server write path, a core
// with the checkpoint key, and the independent verifier's own connection.
type repairEnv struct {
	t     *testing.T
	ctx   context.Context
	db    *gorm.DB
	local *store.LocalStorage
	core  *core.KeyorixCore
	key   []byte
	kid   string
	log   func(n int, age time.Duration)
	open  func() *auditverify.DB
}

func repairEnvSQLite(t *testing.T) *repairEnv {
	f := newDiffFixture(t)
	return &repairEnv{t: t, ctx: f.ctx, db: f.db, local: f.local, core: f.core, key: fixedCheckpointKey, kid: "v1",
		log: f.logEvents, open: f.openIndependent}
}

func repairEnvPostgres(t *testing.T) *repairEnv {
	f := newPGFixture(t)
	return &repairEnv{t: t, ctx: f.ctx, db: f.db, local: f.local, core: f.core, key: fixedCheckpointKey, kid: "v1",
		log: f.logEvents, open: f.openIndependent}
}

// repairBackends runs body on SQLite and on PostgreSQL (skipped without
// KEYORIX_TEST_PG_DSN).
func repairBackends(t *testing.T, body func(t *testing.T, newEnv func(t *testing.T) *repairEnv)) {
	t.Helper()
	for _, b := range []struct {
		name string
		env  func(t *testing.T) *repairEnv
	}{{"sqlite", repairEnvSQLite}, {"postgres", repairEnvPostgres}} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			body(t, b.env)
		})
	}
}

func (e *repairEnv) exec(sql string, args ...any) {
	e.t.Helper()
	require.NoError(e.t, e.db.Exec(sql, args...).Error)
}

func (e *repairEnv) row(id uint) *models.AuditEvent {
	e.t.Helper()
	var r models.AuditEvent
	require.NoError(e.t, e.db.First(&r, id).Error)
	return &r
}

// restore is the AuditRowRestorer of these fixtures: every column back.
func (e *repairEnv) restore(ctx context.Context, original *models.AuditEvent) error {
	return e.db.WithContext(ctx).Save(original).Error
}

// certified builds a checkpointed 12-row chain.
func (e *repairEnv) certified() {
	e.t.Helper()
	e.log(12, time.Hour)
	_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, written)
}

// modifyAndRepair changes row id's description, checks both verifiers read
// BROKEN there, then repairs it from the original.
func (e *repairEnv) modifyAndRepair(id uint) *core.AuditRowRepairResult {
	e.t.Helper()
	orig := e.row(id)
	e.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged by a database writer", id)
	before := e.agree(auditverify.VerdictBroken)
	require.NotNil(e.t, before.FirstBrokenID)
	require.Equal(e.t, uint64(id), *before.FirstBrokenID, before.Reason)
	res, err := e.core.ApplyAuditRowRepair(e.ctx, &core.AuditRowRepair{
		Rows: []core.AuditRowRepairRow{{CertifiedHash: orig.EntryHash, PinSource: "signed checkpoint #1", Modified: e.row(id), Original: orig,
			OriginalSourceDigest: repairSourceDigest}},
		Operator: "ops-oncall", Approver: "sec-officer", OSUser: "keyorix", Reason: "INC-77: description rewritten", Evidence: sealDiffEvidence,
	}, e.restore)
	require.NoError(e.t, err)
	return res
}

// repaired is a certified chain with row 5 repaired.
func repaired(t *testing.T, newEnv func(t *testing.T) *repairEnv) *repairEnv {
	t.Helper()
	e := newEnv(t)
	e.certified()
	e.modifyAndRepair(5)
	return e
}

// agree asserts the online and offline verdicts match want, and returns the
// offline result.
func (e *repairEnv) agree(want auditverify.Verdict) *auditverify.Result {
	e.t.Helper()
	c := core.NewKeyorixCore(e.local)
	c.SetAuditCheckpointKey(e.key, e.kid)
	v, err := c.VerifyAuditChain(e.ctx)
	require.NoError(e.t, err)
	rep, err := c.VerifyAuditChainIncremental(e.ctx)
	require.NoError(e.t, err)
	r, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{CheckpointKey: e.key, PreviousCheckpointKeys: [][]byte{fixedCheckpointKey}})
	require.NoError(e.t, err)
	assert.Equal(e.t, want, r.Verdict, "offline: %s", r.Reason)
	assert.Equal(e.t, want == auditverify.VerdictValid, rep.Valid, "only a valid chain is reported valid (status %s)", rep.Status)
	switch want {
	case auditverify.VerdictRepaired:
		assert.True(e.t, v.Valid, "online walk: %s", v.Reason)
		assert.Positive(e.t, v.Seals)
		assert.Equal(e.t, v.Seals, v.SealRepairs, "every record is a repair")
		assert.Equal(e.t, core.AuditVerifyStatusRepaired, rep.Status, rep.Reason)
		assert.Contains(e.t, rep.StateReason, "the audit chain is repaired")
		assert.Equal(e.t, 5, r.ExitCode())
	case auditverify.VerdictSealed:
		assert.True(e.t, v.Valid, "online walk: %s", v.Reason)
		assert.Less(e.t, v.SealRepairs, v.Seals, "an accepted loss is among the records")
		assert.Equal(e.t, core.AuditVerifyStatusSealed, rep.Status, rep.Reason)
		assert.Equal(e.t, 4, r.ExitCode())
	case auditverify.VerdictBroken:
		assert.False(e.t, v.Valid, "online must read broken too")
		assert.Equal(e.t, core.AuditVerifyStatusBroken, rep.Status)
		assert.Equal(e.t, 1, r.ExitCode())
	}
	return r
}

func (e *repairEnv) sealsValue() string {
	e.t.Helper()
	var row models.SystemMetadata
	require.NoError(e.t, e.db.Where(&models.SystemMetadata{Key: "audit_seals"}).First(&row).Error)
	return row.Value
}

// rewriteLastSealPayload edits the newest record's JSON without re-signing it.
func (e *repairEnv) rewriteLastSealPayload(from, to string) {
	e.t.Helper()
	lines := strings.Split(e.sealsValue(), "\n")
	parts := strings.Split(lines[len(lines)-1], "\x1f")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(e.t, err)
	require.Contains(e.t, string(payload), from)
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), from, to, 1)))
	lines[len(lines)-1] = strings.Join(parts, "\x1f")
	e.exec(`UPDATE system_metadata SET value = ? WHERE key = ?`, strings.Join(lines, "\n"), "audit_seals")
}

// TestDifferential_RepairSeal: a repaired chain reads REPAIRED on both
// verifiers (exit 5, online "repaired", never valid), lists the repair with
// its rows, and stays REPAIRED after later activity and a fresh checkpoint
// (checkpoints resume).
func TestDifferential_RepairSeal(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		e := repaired(t, newEnv)
		r := e.agree(auditverify.VerdictRepaired)
		assert.True(t, r.Seal.Authenticated)
		assert.Contains(t, r.Reason, "the audit chain is repaired: 1 repair(s) restored", "the reason counts the repair")
		assert.True(t, r.Checkpoint.Authenticated, "the checkpoint written by the repair verifies under the seal binding")
		require.Len(t, r.Seal.Seals, 1)
		sl := r.Seal.Seals[0]
		assert.Equal(t, auditverify.SealKindRepair, sl.Kind)
		assert.Equal(t, "ops-oncall", sl.Operator)
		assert.Equal(t, "sec-officer", sl.Approver)
		require.Len(t, sl.Rows, 1)
		assert.Equal(t, uint64(5), sl.Rows[0].ID)
		assert.Equal(t, repairSourceDigest, sl.Rows[0].OriginalSourceDigest)
		var modified core.AuditRowContent
		require.NoError(t, json.Unmarshal(sl.Rows[0].ModifiedRow, &modified))
		assert.Equal(t, "forged by a database writer", modified.Description, "the record keeps the tampered bytes")
		assert.Equal(t, "event 5", e.row(5).Description, "the row holds the original again")
		assert.Contains(t, strings.Join(r.NotProven, "\n"), "who modified audit event #5")

		e.log(3, 0)
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, written, "checkpoints resume after the repair")
		e.agree(auditverify.VerdictRepaired)
	})
}

// TestRepairRow_LossAndRepair_ReadsSealed: VALID < REPAIRED < SEALED: a chain
// with an accepted loss and a repair reads SEALED (exit 4) on both verifiers,
// in either order, and the report lists both kinds.
func TestRepairRow_LossAndRepair_ReadsSealed(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		accept := func(e *repairEnv, del uint) {
			e.exec("DELETE FROM audit_events WHERE id = ?", del)
			plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{del + 1}, Operator: "ops", OSUser: "keyorix",
				Reason: "INC-8", Evidence: sealDiffEvidence})
			require.NoError(t, err)
			_, err = e.core.AcceptAuditLoss(e.ctx, plan)
			require.NoError(t, err)
		}
		kinds := func(r *auditverify.Result) []string {
			var out []string
			for _, sl := range r.Seal.Seals {
				out = append(out, sl.Kind)
			}
			return out
		}

		e := repaired(t, newEnv)
		accept(e, 9)
		r := e.agree(auditverify.VerdictSealed)
		assert.Equal(t, []string{auditverify.SealKindRepair, auditverify.SealKindLoss}, kinds(r))
		assert.Contains(t, r.Reason, "1 loss(es) of audit events were accepted", "the reason counts the loss")
		assert.Contains(t, r.Reason, "and 1 repair(s) restored modified rows", "and the repair beside it")

		e = newEnv(t)
		e.certified()
		accept(e, 9)
		e.agree(auditverify.VerdictSealed)
		e.modifyAndRepair(5)
		r = e.agree(auditverify.VerdictSealed)
		assert.Equal(t, []string{auditverify.SealKindLoss, auditverify.SealKindRepair}, kinds(r))
		assert.Contains(t, r.Reason, "and 1 repair(s) restored modified rows")
	})
}

// TestRepairRow_SealRecordDeletedOrAltered_Broken: requirement 6 of the ADR
// draft: deleting or altering the repair record reads BROKEN on both.
func TestRepairRow_SealRecordDeletedOrAltered_Broken(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		for name, tamper := range map[string]func(e *repairEnv){
			"record deleted":         func(e *repairEnv) { e.exec(`DELETE FROM system_metadata WHERE key = ?`, "audit_seals") },
			"approver altered":       func(e *repairEnv) { e.rewriteLastSealPayload(`"approver":"sec-officer"`, `"approver":"mallory"`) },
			"certified hash altered": func(e *repairEnv) { e.rewriteLastSealPayload(`"certified_hash":"`, `"certified_hash":"0`) },
			"relabelled v1":          func(e *repairEnv) { e.rewriteLastSealPayload(`"v":2`, `"v":1`) },
			"record moved to row 6":  func(e *repairEnv) { e.rewriteLastSealPayload(`"id":5,"certified_hash"`, `"id":6,"certified_hash"`) },
		} {
			t.Run(name, func(t *testing.T) {
				e := repaired(t, newEnv)
				tamper(e)
				e.agree(auditverify.VerdictBroken)
			})
		}
	})
}

// TestRepairRow_EventRemoved_Broken: removing the in-chain
// system.audit_row_repaired event, or relabelling it as an accepted loss,
// reads BROKEN on both.
func TestRepairRow_EventRemoved_Broken(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		e := repaired(t, newEnv)
		e.exec(`DELETE FROM audit_events WHERE event_type = ?`, "system.audit_row_repaired")
		e.agree(auditverify.VerdictBroken)

		// Relabelled and rechained (a writer without the key recomputes every
		// hash after it): the event names a record of the other kind.
		e = repaired(t, newEnv)
		var ev models.AuditEvent
		require.NoError(t, e.db.Where("event_type = ?", "system.audit_row_repaired").First(&ev).Error)
		e.exec(`UPDATE audit_events SET event_type = ? WHERE id = ?`, "system.audit_loss_accepted", ev.ID)
		rechainFrom(t, e.db, ev.ID)
		r := e.agree(auditverify.VerdictBroken)
		assert.NotEmpty(t, r.Reason)
	})
}

// TestRepairRow_RecordReplayedOnAnotherDB_Broken: the audit_seals row of a
// repaired deployment copied into another deployment under the same key reads
// BROKEN there on both verifiers (no in-chain event names it, the row it
// names was never repaired there).
func TestRepairRow_RecordReplayedOnAnotherDB_Broken(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		src := repaired(t, newEnv)
		dst := newEnv(t)
		dst.certified()
		dst.agree(auditverify.VerdictValid)
		require.NoError(t, dst.db.Create(&models.SystemMetadata{Key: "audit_seals", Value: src.sealsValue()}).Error)
		dst.agree(auditverify.VerdictBroken)
	})
}

// TestRepairRow_RowChangedAgainAfterRepair_Broken: requirement 7: a repaired
// row changed again reads BROKEN at its id, also when the writer recomputes
// its hash and every hash after it.
func TestRepairRow_RowChangedAgainAfterRepair_Broken(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		e := repaired(t, newEnv)
		e.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged again", 5)
		r := e.agree(auditverify.VerdictBroken)
		require.NotNil(t, r.FirstBrokenID)
		assert.Equal(t, uint64(5), *r.FirstBrokenID)

		e = repaired(t, newEnv)
		e.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged again", 5)
		rechainFrom(t, e.db, 5)
		r = e.agree(auditverify.VerdictBroken)
		require.NotNil(t, r.FirstBrokenID)
		assert.Equal(t, uint64(5), *r.FirstBrokenID, r.Reason)
		assert.Contains(t, r.Reason, "changed again after the repair")
		c := core.NewKeyorixCore(e.local)
		c.SetAuditCheckpointKey(e.key, e.kid)
		v, err := c.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.NotNil(t, v.FirstBrokenID)
		assert.Equal(t, uint(5), *v.FirstBrokenID, v.Reason)
		assert.Contains(t, v.Reason, "changed again after the repair")
	})
}

// TestRepairRow_CarriedOverRotateKEK: constraint 6: a key change (rotate-kek
// and migrate-provider share PrepareAuditKeyTransition and
// CompleteAuditKeyTransition) carries the repair record over: REPAIRED under
// the new key on both verifiers, and checkpoints still resume.
func TestRepairRow_CarriedOverRotateKEK(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		e := repaired(t, newEnv)
		before := e.sealsValue()
		require.NoError(t, e.core.PrepareAuditKeyTransition(e.ctx, ktKey2, "v2"))
		c2 := core.NewKeyorixCore(e.local)
		c2.SetAuditCheckpointKey(ktKey2, "v2")
		done, err := c2.CompleteAuditKeyTransition(e.ctx)
		require.NoError(t, err)
		require.True(t, done)
		e.core, e.key, e.kid = c2, ktKey2, "v2"
		assert.NotEqual(t, before, e.sealsValue(), "the record is re-signed under the new key")
		r := e.agree(auditverify.VerdictRepaired)
		require.Len(t, r.Seal.Seals, 1)
		assert.Equal(t, auditverify.SealKindRepair, r.Seal.Seals[0].Kind)
		e.log(2, 0)
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, written)
		e.agree(auditverify.VerdictRepaired)
	})
}

// TestRepairRow_V1VerifierReadsBroken: requirement 1 across versions. A
// verifier that predates repair records (auditverify and internal/core at
// main 5c514cdac: ParseSeals refused any record whose v is not 1, and
// Verify escalates an unparseable audit_seals row to BROKEN) must read a
// repaired chain BROKEN, never VALID. parseSealsV1 is that reader's parse rule,
// verbatim; it is run on the real record a repair writes. The current
// reader's own BROKEN for a record forced back to v 1 is in
// TestRepairRow_SealRecordDeletedOrAltered_Broken ("relabelled v1").
func TestRepairRow_V1VerifierReadsBroken(t *testing.T) {
	t.Parallel()
	repairBackends(t, func(t *testing.T, newEnv func(t *testing.T) *repairEnv) {
		e := repaired(t, newEnv)
		_, err := parseSealsV1(e.sealsValue())
		require.Error(t, err, "a v1 reader must reject the repair record (and so read the chain BROKEN)")

		// The same reader still accepts an accepted-loss record: only the new
		// kind is unreadable to it.
		l := newEnv(t)
		l.certified()
		l.exec("DELETE FROM audit_events WHERE id = 4")
		plan, err := l.core.PlanAuditLossAcceptance(l.ctx, core.AuditLossRequest{BrokenIDs: []uint{5}, Operator: "ops", OSUser: "keyorix",
			Reason: "INC-9", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = l.core.AcceptAuditLoss(l.ctx, plan)
		require.NoError(t, err)
		recs, err := parseSealsV1(l.sealsValue())
		require.NoError(t, err)
		require.Len(t, recs, 1)
	})
}

// parseSealsV1 is ParseSeals' record check as it stood before repair records
// (main 5c514cdac, internal/auditverify/seal.go): line shape, base64, JSON,
// v == 1 and a loss. The link and shape checks after it are omitted: the
// version check is what a v 2 record fails.
func parseSealsV1(val string) ([]map[string]any, error) {
	var out []map[string]any
	for line := range strings.SplitSeq(val, "\n") {
		parts := strings.Split(line, "\x1f")
		if len(parts) != 4 || parts[0] != "aseal-v1" || parts[2] == "" {
			return nil, assert.AnError
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, err
		}
		var r struct {
			V          int               `json:"v"`
			Gaps       []json.RawMessage `json:"gaps"`
			Truncation json.RawMessage   `json:"truncation"`
		}
		if err := json.Unmarshal(payload, &r); err != nil || r.V != 1 || (len(r.Gaps) == 0 && len(r.Truncation) == 0) {
			return nil, assert.AnError
		}
		out = append(out, map[string]any{"v": r.V})
	}
	return out, nil
}

// rechainFrom recomputes entry_hash (and the next prev_hash) for every row
// from id on, as a database writer without the checkpoint key can: the walk
// links again, only signed artifacts and the repair record can tell.
func rechainFrom(t *testing.T, db *gorm.DB, id uint) {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, db.Where("id >= ?", id).Order("id").Find(&rows).Error)
	prev := rows[0].PrevHash
	for _, r := range rows {
		h := store.ComputeAuditEntryHash(&r, prev)
		require.NoError(t, db.Exec("UPDATE audit_events SET prev_hash = ?, entry_hash = ? WHERE id = ?", prev, h, r.ID).Error)
		prev = h
	}
}
