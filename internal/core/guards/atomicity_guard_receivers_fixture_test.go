package guards

import (
	"path/filepath"
	"testing"
)

// plantedReceiversSource: a service type the guard has no name for (widgetService, holding a
// storage.Storage), a *KeyorixCore method whose receiver variable is k, and an unrelated type.
const plantedReceiversSource = `package widgets

type widgetService struct {
	store storage.Storage
}

type notStorage struct {
	name string
}

// Two writes on the new receiver, outside any transaction.
func (s *widgetService) plantedNewReceiverTwoWrites(ctx context.Context) error {
	if err := s.store.CreateThing(ctx, 1); err != nil {
		return err
	}
	return s.store.DeleteThing(ctx, 2)
}

// The same two writes inside one transaction: atomic.
func (s *widgetService) plantedNewReceiverOneTx(ctx context.Context) error {
	return s.store.WithTransaction(ctx, func(tx storage.Storage) error {
		if err := tx.CreateThing(ctx, 1); err != nil {
			return err
		}
		return tx.DeleteThing(ctx, 2)
	})
}

// A write escaping the transaction it appears to be in, on the new receiver.
func (s *widgetService) plantedNewReceiverEscape(ctx context.Context) error {
	return s.store.WithTransaction(ctx, func(tx storage.Storage) error {
		return s.store.CreateThing(ctx, 1)
	})
}

// Success audit before a later write, on the new receiver.
func (s *widgetService) plantedNewReceiverAuditThenWrite(ctx context.Context) error {
	s.writeAuditEvent(ctx, "widget.done", nil, nil, "")
	return s.store.CreateThing(ctx, 1)
}

// The base receiver under another variable name: the old scan assumed c.
func (k *KeyorixCore) plantedBaseReceiverNamedK(ctx context.Context) error {
	if err := k.storage.CreateThing(ctx, 1); err != nil {
		return err
	}
	return k.storage.DeleteThing(ctx, 2)
}

// A type that holds no storage handle is not a receiver.
func (n *notStorage) plantedUnrelated(ctx context.Context) error {
	if err := n.store.CreateThing(ctx, 1); err != nil {
		return err
	}
	return n.store.DeleteThing(ctx, 2)
}
`

// TestAtomicityGuard_NewReceiverTypeTurnsItRed plants the gap #5334 names: before the
// receiver set was discovered, a new type holding a storage.Storage (or a *KeyorixCore
// method with a receiver variable other than c) could make two separate writes, or a
// success audit before a write, or an escaping call, and no scan reported it.
func TestAtomicityGuard_NewReceiverTypeTurnsItRed(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": plantedReceiversSource})
	files := []string{filepath.Join(root, "planted.go")}

	writeHits := map[string]atomicityHit{}
	for _, h := range scanAtomicityHits(t, files) {
		writeHits[h.fn] = h
	}
	for _, fn := range []string{"(*widgetService).plantedNewReceiverTwoWrites", "(*KeyorixCore).plantedBaseReceiverNamedK"} {
		h, ok := writeHits[fn]
		if !ok {
			t.Errorf("%s makes 2 writes outside a transaction on a receiver the old scan did not walk: the guard must report it", fn)
			continue
		}
		if !h.widened {
			t.Errorf("%s is outside the pre-widening scan: it must be report-only (widened), not blocking", fn)
		}
	}
	for _, fn := range []string{"(*widgetService).plantedNewReceiverOneTx", "(*notStorage).plantedUnrelated"} {
		if _, ok := writeHits[fn]; ok {
			t.Errorf("%s is atomic or not a storage receiver: the guard must not report it", fn)
		}
	}

	escapes := map[string]bool{}
	for _, h := range scanEscapeHits(t, files) {
		if !h.widened {
			t.Errorf("escape on %s is on a new receiver: must be widened", h.fn)
		}
		escapes[h.fn] = true
	}
	if !escapes["(*widgetService).plantedNewReceiverEscape"] {
		t.Errorf("plantedNewReceiverEscape calls its storage field inside a WithTransaction closure: the guard must report it")
	}
	if escapes["(*widgetService).plantedNewReceiverOneTx"] {
		t.Errorf("plantedNewReceiverOneTx uses the tx parameter: the guard must not report it")
	}

	auditHits := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		auditHits[h.fn] = h.widened
	}
	if widened, ok := auditHits["(*widgetService).plantedNewReceiverAuditThenWrite"]; !ok || !widened {
		t.Errorf("plantedNewReceiverAuditThenWrite writes a success audit before a write on a new receiver: the guard must report it as widened")
	}
}

// TestAtomicityGuard_LegacyShapeStaysBlocking pins that the widening did not soften what
// the guard already caught: a *KeyorixCore method named c is not widened.
func TestAtomicityGuard_LegacyShapeStaysBlocking(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": `package core

func (c *KeyorixCore) plantedLegacy(ctx context.Context) error {
	if err := c.storage.CreateThing(ctx, 1); err != nil {
		return err
	}
	return c.storage.DeleteThing(ctx, 2)
}
`})
	hits := scanAtomicityHits(t, []string{filepath.Join(root, "planted.go")})
	if len(hits) != 1 || hits[0].widened {
		t.Fatalf("a base receiver named c must stay a blocking hit, got %+v", hits)
	}
}
