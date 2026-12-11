package guards

import (
	"path/filepath"
	"slices"
	"testing"
)

// planted names a file of a synthetic tree. It is built here, not written as a "x.go"
// literal, because TestNamedSourceFilesExist reads every such literal as a real file.
func planted(stem string) string { return stem + ".go" }

// plantedWide runs the widened scan over a synthetic tree and returns the hit keys.
// Every directory of the tree keeps plain keys except "sub" and "admin".
func plantedWide(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, files)
	var paths []string
	for rel := range files {
		paths = append(paths, filepath.Join(root, filepath.FromSlash(rel)))
	}
	plain := func(dir string) bool {
		base := filepath.Base(dir)
		return base != "sub" && base != "admin"
	}
	rel := func(p string) string {
		r, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(r)
	}
	var keys []string
	for _, h := range scanAtomicityHitsWide(t, paths, plain, rel) {
		keys = append(keys, h.fn)
	}
	return keys
}

// TestAtomicityGuard_Widened_PlantedBlindSpots plants one function per blind spot of the
// blocking guard, each with two writes that the blocking scan (scanAtomicityHits) does NOT
// report, and a known-good control per shape that the widened scan must NOT report. A
// planted function that stops being reported means the guard went blind to that shape
// again; a control that starts being reported means it went noisy.
func TestAtomicityGuard_Widened_PlantedBlindSpots(t *testing.T) {
	t.Parallel()
	got := plantedWide(t, map[string]string{
		planted("core"): `package core

// (a) two writes, one of them hidden behind a helper.
func (c *KeyorixCore) plantedHelperHidden(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx); err != nil {
		return err
	}
	return c.finishThing(ctx)
}

func (c *KeyorixCore) finishThing(ctx context.Context) error {
	return c.storage.UpdateThing(ctx)
}

// (a) the same, two helper hops deep and through a free function.
func (c *KeyorixCore) plantedTwoHops(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx); err != nil {
		return err
	}
	return c.outer(ctx)
}

func (c *KeyorixCore) outer(ctx context.Context) error { return viaFree(c, ctx) }

func viaFree(c *KeyorixCore, ctx context.Context) error { return c.storage.DeleteThing(ctx) }

// (b) a receiver type the blocking scan has no idea about, with its own receiver name.
func (w *newWorker) plantedNewReceiver(ctx context.Context) error {
	if err := w.storage.CreateThing(ctx); err != nil {
		return err
	}
	return w.store.UpdateThing(ctx)
}

// (b) a free function writing through a store parameter.
func plantedFreeFunc(ctx context.Context, store Storage) error {
	if err := store.CreateThing(ctx); err != nil {
		return err
	}
	return store.DeleteThing(ctx)
}

// CONTROLS, none may be reported.

// one write plus a helper that only audits: not a business write (see atomicityWideSideEffectRe).
func (c *KeyorixCore) controlAuditHelper(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx); err != nil {
		return err
	}
	return c.recordAudit(ctx)
}

func (c *KeyorixCore) recordAudit(ctx context.Context) error {
	return c.storage.CreateAuditEvent(ctx)
}

// two writes, both inside one WithTransaction closure: atomic.
func (c *KeyorixCore) controlTransactional(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx Storage) error {
		if err := tx.CreateThing(ctx); err != nil {
			return err
		}
		return c.finishThing(ctx)
	})
}

// a helper that only reads.
func (c *KeyorixCore) controlReadHelper(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx); err != nil {
		return err
	}
	return c.loadThing(ctx)
}

func (c *KeyorixCore) loadThing(ctx context.Context) error {
	_, err := c.storage.GetThing(ctx)
	return err
}

// a mutually recursive pair with no write at all: the fixed point must terminate and stay silent.
func (c *KeyorixCore) pingPong(ctx context.Context) error { return c.pongPing(ctx) }
func (c *KeyorixCore) pongPing(ctx context.Context) error { return c.pingPong(ctx) }
func (c *KeyorixCore) controlCycle(ctx context.Context) error {
	if err := c.pingPong(ctx); err != nil {
		return err
	}
	return c.pongPing(ctx)
}

func init() {}
func init() {}
`,
		// (c) a core subpackage and server/admin: the dirs are scanned and keep a dir prefix.
		planted("sub/sub"): `package sub

func (s *subWorker) plantedSubpackage(ctx context.Context) error {
	if err := s.store.CreateThing(ctx); err != nil {
		return err
	}
	return s.store.RevokeThing(ctx)
}
`,
		planted("admin/admin"): `package admin

func runPlantedAdmin(ctx context.Context, store Storage) error {
	if err := store.UpdateThing(ctx); err != nil {
		return err
	}
	return store.DeleteThing(ctx)
}
`,
	})

	for _, want := range []string{
		"(*KeyorixCore).plantedHelperHidden",
		"(*KeyorixCore).plantedTwoHops",
		"(*newWorker).plantedNewReceiver",
		"plantedFreeFunc",
		"sub:(*subWorker).plantedSubpackage",
		"admin:runPlantedAdmin",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("the widened scan must report %s (planted two-write function), got %v", want, got)
		}
	}
	for _, control := range []string{
		"(*KeyorixCore).controlAuditHelper",
		"(*KeyorixCore).controlTransactional",
		"(*KeyorixCore).controlReadHelper",
		"(*KeyorixCore).controlCycle",
		"init",
	} {
		if slices.Contains(got, control) {
			t.Errorf("the widened scan must NOT report the control %s, got %v", control, got)
		}
	}
}

// TestAtomicityGuard_Widened_VerdictGoesRedOnAnUnlistedHitAndGreenOnAListedOne drives the
// guard's own decision (what TestAtomicityGuard_Widened_UnclassifiedMultiWriteFunction
// reports through the rollout wrapper) with a planted hit: red when neither ledger lists
// it, green when the widened ledger or the blocking ledger does, and a row that is no
// longer a hit is reported stale.
func TestAtomicityGuard_Widened_VerdictGoesRedOnAnUnlistedHitAndGreenOnAListedOne(t *testing.T) {
	t.Parallel()
	hits := []atomicityHit{{fn: "(*newWorker).planted", file: planted("x"), writes: []string{"storage.CreateThing@3", "via helper@4"}}}
	if un, st := atomicityWideVerdict(hits, map[string]bool{}, map[string]string{}); len(un) != 1 || len(st) != 0 {
		t.Errorf("an unlisted planted hit must be unclassified (red), got unclassified=%v stale=%v", un, st)
	}
	if un, st := atomicityWideVerdict(hits, map[string]bool{}, map[string]string{"(*newWorker).planted": "U"}); len(un) != 0 || len(st) != 0 {
		t.Errorf("a hit listed in the widened ledger must be green, got unclassified=%v stale=%v", un, st)
	}
	if un, st := atomicityWideVerdict(hits, map[string]bool{"(*newWorker).planted": true}, map[string]string{}); len(un) != 0 || len(st) != 0 {
		t.Errorf("a hit listed in the blocking ledger must be green, got unclassified=%v stale=%v", un, st)
	}
	if un, st := atomicityWideVerdict(nil, map[string]bool{}, map[string]string{"(*newWorker).gone": "U"}); len(un) != 0 || len(st) != 1 {
		t.Errorf("a widened-ledger row with no hit must be stale (red), got unclassified=%v stale=%v", un, st)
	}
}

// TestAtomicityGuard_Widened_BlockingScanIsBlindToThePlants proves the plants are real
// blind spots rather than shapes the blocking scan already sees: the same tree, fed to
// scanAtomicityHits, reports none of the planted functions. This is the "known-bad case
// the old guard passes" half of the red proof for #5334.
func TestAtomicityGuard_Widened_BlockingScanIsBlindToThePlants(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{planted("core"): `package core

func (c *KeyorixCore) plantedHelperHidden(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx); err != nil {
		return err
	}
	return c.finishThing(ctx)
}

func (c *KeyorixCore) finishThing(ctx context.Context) error {
	return c.storage.UpdateThing(ctx)
}

func (w *newWorker) plantedNewReceiver(ctx context.Context) error {
	if err := w.storage.CreateThing(ctx); err != nil {
		return err
	}
	return w.store.UpdateThing(ctx)
}

func plantedFreeFunc(ctx context.Context, store Storage) error {
	if err := store.CreateThing(ctx); err != nil {
		return err
	}
	return store.DeleteThing(ctx)
}
`})
	for _, h := range scanAtomicityHits(t, []string{filepath.Join(root, planted("core"))}) {
		t.Errorf("the blocking scan reports %s: the plant is not a blind spot of it, so it proves nothing about the widened scan", h.fn)
	}
}
