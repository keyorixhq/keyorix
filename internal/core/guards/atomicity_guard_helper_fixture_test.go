package guards

import (
	"path/filepath"
	"testing"
)

// plantedHelperSource is one package: three package-local helpers and the methods
// that call them. insertThingRow writes through its storage parameter; insertInOwnTx
// opens its own transaction; readThing only reads; purgeThing writes only inside
// besteffort.Run.
const plantedHelperSource = `package core

func insertThingRow(ctx context.Context, st storage.Storage, id uint) error {
	return st.CreateThing(ctx, id)
}

func insertInOwnTx(ctx context.Context, st storage.Storage, id uint) error {
	return st.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.CreateThing(ctx, id)
	})
}

func readThing(ctx context.Context, st storage.Storage, id uint) error {
	_, err := st.GetThing(ctx, id)
	return err
}

func purgeThing(ctx context.Context, st storage.Storage, id uint) {
	besteffort.Run(ctx, "x.purge", func() error { return st.DeleteThing(ctx, id) })
}

// A direct write and a helper-wrapped write, outside any transaction.
func (c *KeyorixCore) plantedDirectPlusHelper(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return insertThingRow(ctx, c.storage, 1)
}

// Two helper-wrapped writes: each is its own commit.
func (c *KeyorixCore) plantedTwoHelpers(ctx context.Context) error {
	if err := insertThingRow(ctx, c.storage, 1); err != nil {
		return err
	}
	return insertInOwnTx(ctx, c.storage, 2)
}

// The core itself handed to the helper.
func (c *KeyorixCore) plantedHelperTakingCore(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return coreWritesThing(ctx, c)
}

func coreWritesThing(ctx context.Context, c *KeyorixCore) error {
	return c.CreateThing(ctx)
}

// Not hits: one write, the helper called with the transaction handle inside the
// caller's own transaction, a read-only helper, a best-effort-only helper.
func (c *KeyorixCore) plantedOneTx(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if err := insertThingRow(ctx, tx, 1); err != nil {
			return err
		}
		return tx.CreateOther(ctx)
	})
}

func (c *KeyorixCore) plantedReadHelper(ctx context.Context) error {
	if err := readThing(ctx, c.storage, 1); err != nil {
		return err
	}
	return c.storage.CreateOther(ctx)
}

func (c *KeyorixCore) plantedBestEffortHelper(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	purgeThing(ctx, c.storage, 1)
	return nil
}

// Success audit event before a helper-wrapped write.
func (c *KeyorixCore) plantedAuditThenHelper(ctx context.Context) error {
	c.writeAuditEvent(ctx, "x.done", nil, nil, "")
	return insertThingRow(ctx, c.storage, 1)
}

// Not a hit: a failure event claims nothing a later write could falsify.
func (c *KeyorixCore) plantedFailedAuditThenHelper(ctx context.Context) error {
	c.writeAuditEventFailed(ctx, "x.failed", nil, nil, "", "")
	return insertThingRow(ctx, c.storage, 1)
}

// Not a hit: the audit follows the helper-wrapped write.
func (c *KeyorixCore) plantedHelperThenAudit(ctx context.Context) error {
	if err := insertThingRow(ctx, c.storage, 1); err != nil {
		return err
	}
	c.writeAuditEvent(ctx, "x.done", nil, nil, "")
	return nil
}
`

// TestAtomicityGuard_FollowsPackageLocalHelpers plants functions whose writes sit
// behind package-local helpers (CORE-ERRORS-TAILS-1 item 4, #5334). Before the
// widening the scanners saw only c.storage.<Write> and c.<Write> calls inside methods
// on *KeyorixCore/*AnomalyDetector, so each planted "must report" function showed a
// single write (or none) and was never flagged, and each success audit before a
// helper-wrapped write was not "before a write" at all.
func TestAtomicityGuard_FollowsPackageLocalHelpers(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": plantedHelperSource})
	files := []string{filepath.Join(root, "planted.go")}

	writeHits := map[string]bool{}
	for _, h := range scanAtomicityHits(t, files) {
		writeHits[h.fn] = true
	}
	for _, fn := range []string{"plantedDirectPlusHelper", "plantedTwoHelpers", "plantedHelperTakingCore"} {
		if !writeHits["(*KeyorixCore)."+fn] {
			t.Errorf("%s makes 2 writes outside a transaction, one or both behind a package-local helper: the guard must report it", fn)
		}
	}
	for _, fn := range []string{"plantedOneTx", "plantedReadHelper", "plantedBestEffortHelper"} {
		if writeHits["(*KeyorixCore)."+fn] {
			t.Errorf("%s is not a multi-write function outside a transaction (transaction-handle call, read-only helper, or best-effort helper): the guard must not report it", fn)
		}
	}

	auditHits := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		auditHits[h.fn] = true
	}
	if !auditHits["(*KeyorixCore).plantedAuditThenHelper"] {
		t.Errorf("plantedAuditThenHelper writes a success audit event before a helper-wrapped write: the guard must report it")
	}
	for _, fn := range []string{"plantedFailedAuditThenHelper", "plantedHelperThenAudit"} {
		if auditHits["(*KeyorixCore)."+fn] {
			t.Errorf("%s: a failure event, or an audit after the write, claims nothing a later write could falsify: the guard must not report it", fn)
		}
	}
}
