package guards

import (
	"path/filepath"
	"testing"
)

// plantedHelperChainSource plants write-through-helper chains of every length the
// guard must and must not follow (GUARD-ATOMICITY-BLINDSPOTS-1 item 1). Only
// chainLeaf and chainLeafTx write directly; everything above them just passes a
// handle on.
const plantedHelperChainSource = `package core

func chainLeaf(ctx context.Context, st storage.Storage, id uint) error {
	return st.CreateThing(ctx, id)
}

func chainLeafTx(ctx context.Context, st storage.Storage, id uint) error {
	return st.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.CreateThing(ctx, id)
	})
}

func chainReadOnly(ctx context.Context, st storage.Storage, id uint) error {
	_, err := st.GetThing(ctx, id)
	return err
}

// depth 2 and depth 3: helpers that only forward the handle.
func chainMid(ctx context.Context, st storage.Storage, id uint) error {
	return chainLeaf(ctx, st, id)
}

func chainOuter(ctx context.Context, st storage.Storage, id uint) error {
	return chainMid(ctx, st, id)
}

// through the core handed down as a whole, and through <core>.storage.
func chainViaCore(ctx context.Context, c *KeyorixCore, id uint) error {
	return chainLeaf(ctx, c.storage, id)
}

// depth 4: one helper too many.
func chainTooDeepA(ctx context.Context, st storage.Storage) error { return chainOuter(ctx, st, 1) }

// a call cycle with a write reachable from it.
func chainPing(ctx context.Context, st storage.Storage, n int) error {
	if n == 0 {
		return chainLeaf(ctx, st, 1)
	}
	return chainPong(ctx, st, n-1)
}

func chainPong(ctx context.Context, st storage.Storage, n int) error {
	return chainPing(ctx, st, n)
}

// a cycle with no write anywhere in it.
func chainSpinA(ctx context.Context, st storage.Storage, n int) error { return chainSpinB(ctx, st, n) }
func chainSpinB(ctx context.Context, st storage.Storage, n int) error { return chainSpinA(ctx, st, n) }

// reaches a write only from inside a best-effort closure.
func chainBestEffort(ctx context.Context, st storage.Storage) {
	besteffort.Run(ctx, "x.purge", func() error { return chainLeaf(ctx, st, 1) })
}

// must report: a direct write plus a write 2 helpers down.
func (c *KeyorixCore) plantedChainDepth2(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainMid(ctx, c.storage, 1)
}

// must report: a direct write plus a write 3 helpers down.
func (c *KeyorixCore) plantedChainDepth3(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainOuter(ctx, c.storage, 1)
}

// must report: two chains, each its own commit.
func (c *KeyorixCore) plantedTwoChains(ctx context.Context) error {
	if err := chainOuter(ctx, c.storage, 1); err != nil {
		return err
	}
	return chainMid(ctx, c.storage, 2)
}

// must report: the chain starts from the core itself.
func (c *KeyorixCore) plantedChainFromCore(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainViaCore(ctx, c, 1)
}

// must report, and must terminate: the write sits behind a cycle.
func (c *KeyorixCore) plantedChainBehindCycle(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainPing(ctx, c.storage, 3)
}

// must report: a chain ending in a helper that opens its own transaction is one
// commit, and the direct write is another.
func (c *KeyorixCore) plantedChainOwnTx(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainOwnTx(ctx, c.storage)
}

func chainOwnTx(ctx context.Context, st storage.Storage) error { return chainLeafTx(ctx, st, 1) }

// must NOT report: the same chain, one transaction.
func (c *KeyorixCore) plantedChainOneTx(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if err := chainOuter(ctx, tx, 1); err != nil {
			return err
		}
		return tx.CreateOther(ctx)
	})
}

// must NOT report: a chain that only reads.
func (c *KeyorixCore) plantedChainReadOnly(ctx context.Context) error {
	if err := chainReadOnly(ctx, c.storage, 1); err != nil {
		return err
	}
	return c.storage.CreateOther(ctx)
}

// must NOT report: a cycle with no write.
func (c *KeyorixCore) plantedChainSpin(ctx context.Context) error {
	if err := chainSpinA(ctx, c.storage, 1); err != nil {
		return err
	}
	return c.storage.CreateOther(ctx)
}

// must NOT report: the write is only reachable from a best-effort closure.
func (c *KeyorixCore) plantedChainBestEffort(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	chainBestEffort(ctx, c.storage)
	return nil
}

// the documented limit: a write 4 helpers down is not attributed to the caller.
func (c *KeyorixCore) plantedChainTooDeep(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return chainTooDeepA(ctx, c.storage)
}

// audit before a write that sits 3 helpers down.
func (c *KeyorixCore) plantedAuditThenChain(ctx context.Context) error {
	c.writeAuditEvent(ctx, "x.done", nil, nil, "")
	return chainOuter(ctx, c.storage, 1)
}
`

// TestAtomicityGuard_FollowsHelperChains plants a write behind 2 and 3 helper calls,
// behind a call cycle, and the shapes that must stay quiet (GUARD-ATOMICITY-BLINDSPOTS-1
// item 1). The one-level scan of #5334 saw only a helper that writes itself, so a
// helper that merely forwards the handle was not a helper and every "must report" caller
// below showed one write.
func TestAtomicityGuard_FollowsHelperChains(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": plantedHelperChainSource})
	files := []string{filepath.Join(root, "planted.go")}

	writeHits := map[string]bool{}
	for _, h := range scanAtomicityHits(t, files) {
		writeHits[h.fn] = true
	}
	for _, fn := range []string{
		"plantedChainDepth2", "plantedChainDepth3", "plantedTwoChains",
		"plantedChainFromCore", "plantedChainBehindCycle", "plantedChainOwnTx",
	} {
		if !writeHits["(*KeyorixCore)."+fn] {
			t.Errorf("%s makes 2 writes outside a transaction, one behind a chain of package-local helpers: the guard must report it", fn)
		}
	}
	for _, fn := range []string{
		"plantedChainOneTx", "plantedChainReadOnly", "plantedChainSpin", "plantedChainBestEffort",
		"plantedChainTooDeep", // the bound: pinned so widening it is a decision, not an accident
	} {
		if writeHits["(*KeyorixCore)."+fn] {
			t.Errorf("%s: the guard must not report it (one transaction, read-only chain, write-free cycle, best-effort-only, or a chain past the depth bound)", fn)
		}
	}

	auditHits := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		auditHits[h.fn] = true
	}
	if !auditHits["(*KeyorixCore).plantedAuditThenChain"] {
		t.Errorf("plantedAuditThenChain writes a success audit event before a write 3 helpers down: the guard must report it")
	}
}
