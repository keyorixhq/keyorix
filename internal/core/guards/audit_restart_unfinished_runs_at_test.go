package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAuditRestartUnfinished_RunsAtFollowsBoundClosures pins ruRunsAt, the
// position the core-sinks guard compares with the refusal: a sink inside a
// literal bound to a local name counts where that name is first called. The
// #6263 shape (body declared above the refusing retry loop) passes; the same
// body called before the refusal, or never called by name, is still caught.
func TestAuditRestartUnfinished_RunsAtFollowsBoundClosures(t *testing.T) {
	const src = `package core
func (c *KeyorixCore) laterCall() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	for {
		if err := c.refuseWhileAuditRestartUnfinished(ctx, "p"); err != nil { return }
		_ = c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return purge(tx) })
	}
}
func (c *KeyorixCore) earlierCall() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	_ = c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return purge(tx) })
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
}
func (c *KeyorixCore) passedByName() {
	var purge = func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	_ = c.storage.WithTransaction(ctx, purge)
}
func (c *KeyorixCore) nested() {
	inner := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	outer := func(tx storage.Storage) error { return inner(tx) }
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	_ = c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return outer(tx) })
}
func (c *KeyorixCore) passedThenCalled() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	_ = c.storage.WithTransaction(ctx, purge)
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	_ = purge(nil)
}
func (c *KeyorixCore) aliasedEarly() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	run := purge
	_ = run(nil)
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	_ = purge(nil)
}
func (c *KeyorixCore) shadowedLater() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	_ = c.storage.WithTransaction(ctx, purge)
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	{
		purge := func(tx storage.Storage) error { return nil }
		_ = purge(nil)
	}
}
func (c *KeyorixCore) shadowedOnly() {
	purge := func(tx storage.Storage) error { _, _, err := tx.DeleteAuditLogsBefore(ctx, cut); return err }
	_ = c.refuseWhileAuditRestartUnfinished(ctx, "p")
	if true {
		purge := func(tx storage.Storage) error { return nil }
		_ = purge(nil)
	}
}
`
	f, err := parser.ParseFile(token.NewFileSet(), "runs_at_input", src, 0)
	require.NoError(t, err)
	refusedFirst := map[string]bool{}
	for _, d := range f.Decls {
		fd := d.(*ast.FuncDecl)
		refuse := lhFirstPos(fd.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == restartUnfinishedHelper })
		sink := lhFirstPos(fd.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == "DeleteAuditLogsBefore" })
		require.True(t, refuse.IsValid() && sink.IsValid(), fd.Name.Name)
		var ce *ast.CallExpr
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && c.Pos() == sink {
				ce = c
			}
			return ce == nil
		})
		refusedFirst[fd.Name.Name] = refuse < ruRunsAt(fd.Body, ce)
	}
	require.Equal(t, map[string]bool{
		"laterCall":    true,  // #6263: the body runs after the refusal
		"earlierCall":  false, // the body runs before the refusal
		"passedByName": false, // never called by name: checked where written
		"nested":       true,  // inner runs through outer, after the refusal
		// #6355 review: a bound literal that can run other than through a
		// direct call of its own name is checked where written.
		"passedThenCalled": false, // passed as a value before the refusal, called after
		"aliasedEarly":     false, // copied and run before the refusal
		"shadowedLater":    false, // a different, shadowing purge is the call after the refusal
		"shadowedOnly":     false, // never called itself: the only call after the refusal is a shadow
	}, refusedFirst)
}
