// audit_seal_reseal_pin_test.go — the re-seal's own check of what the plan
// walked (INFOSEC-SEAL-FIX-1). resealAuditCheckpoint pins the head row and
// a floor on the chained count after its verifying walk; the .../event
// subtests of the ChainMoved tests cannot show these failing, because the
// seal-event check refuses those cases first.
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditSeal_ResealRefusesChainBelowPin: the re-seal's own check of the
// pin (resealAuditCheckpoint), which the .../event subtests cannot show
// failing because the seal-event check refuses those first. A pinned head that
// is gone or rewritten, or a chain holding fewer events than the plan walked
// plus its event, is refused before any checkpoint is written.
func TestAuditSeal_ResealRefusesChainBelowPin(t *testing.T) {
	cases := map[string]struct {
		pin  func(head uint, hash string) AuditSealCount
		want string
	}{
		"head-gone": {func(head uint, hash string) AuditSealCount {
			return AuditSealCount{HeadID: head + 1000, HeadHash: hash}
		}, "is gone"},
		"head-rewritten": {func(head uint, _ string) AuditSealCount {
			return AuditSealCount{HeadID: head, HeadHash: strings.Repeat("0", 64)}
		}, "was rewritten"},
		"count-below-plan": {func(head uint, hash string) AuditSealCount {
			return AuditSealCount{HeadID: head, HeadHash: hash, Events: 1 << 30}
		}, "the plan walked"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				sealAccept(t, e.c, sealReq(sealDeleteRow(t, e, e.c, 3)))
				c := e.restart()
				head, err := c.storage.MaxAuditEventID(ctx)
				require.NoError(t, err)
				hash, found, err := c.storage.AuditEntryHashByID(ctx, head)
				require.NoError(t, err)
				require.True(t, found)
				_, _, err = c.resealAuditCheckpoint(ctx, false, AuditSealCount{HeadID: head, HeadHash: hash})
				require.NoError(t, err, "calibration: the re-seal passes on the pin the chain holds")
				before, err := c.storage.LatestAuditCheckpoint(ctx)
				require.NoError(t, err)

				_, _, err = c.resealAuditCheckpoint(ctx, false, tc.pin(head, hash))
				require.Error(t, err)
				assert.Contains(t, err.Error(), "the audit chain changed while the seal was written")
				assert.Contains(t, err.Error(), tc.want)
				assert.True(t, strings.HasPrefix(err.Error(), "accept-loss: "), "%v", err)
				after, err := c.storage.LatestAuditCheckpoint(ctx)
				require.NoError(t, err)
				assert.Equal(t, before.ID, after.ID, "no checkpoint is written")
			})
		})
	}
}

// TestRepairRow_ResealErrorsNameRepairRow: after a row repair the re-seal's
// errors name repair-row, the command the operator ran, not accept-loss.
func TestRepairRow_ResealErrorsNameRepairRow(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		plan, err := e.c.PlanAuditRowRepair(ctx, repairPlanReq(orig))
		require.NoError(t, err)
		_, err = e.c.RepairAuditRows(ctx, plan, repairStoreRestorer(t, e.c))
		require.NoError(t, err)

		c := e.restart()
		head, err := c.storage.MaxAuditEventID(ctx)
		require.NoError(t, err)
		_, _, err = c.resealAuditCheckpoint(ctx, false, AuditSealCount{HeadID: head, HeadHash: strings.Repeat("0", 64)})
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "repair-row: "), "%v", err)
	})
}

// TestRestartChain_ResealErrorsNameRestartChain: after a segment restart the
// re-seal's errors name restart-chain, the command the operator ran, not
// accept-loss.
func TestRestartChain_ResealErrorsNameRestartChain(t *testing.T) {
	f := brokenAtFive(t)
	line, _ := f.signedRestart(5)
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.NoError(t, err)

	head, err := f.c.storage.MaxAuditEventID(f.ctx)
	require.NoError(t, err)
	_, _, err = f.c.resealAuditCheckpoint(f.ctx, false, AuditSealCount{HeadID: head, HeadHash: strings.Repeat("0", 64)})
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "restart-chain: "), "%v", err)
}
