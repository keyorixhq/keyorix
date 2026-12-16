package guards

import (
	"path/filepath"
	"testing"
)

// plantedPointerFieldSource holds the storage handle as a pointer to the interface, a
// shape atomicityReceivers did not discover (GUARD-ATOMICITY-BLINDSPOTS-2 item 2).
const plantedPointerFieldSource = `package core

type pointerSvc struct {
	db *storage.Storage
}

type plainPtrSvc struct {
	name *string
}

// must report: two writes through a pointer-typed handle field.
func (s *pointerSvc) plantedPointerTwoWrites(ctx context.Context) error {
	if err := s.db.CreateThing(ctx); err != nil {
		return err
	}
	return s.db.DeleteOther(ctx)
}

// must report (audit): a success event before a write through the pointer field.
func (s *pointerSvc) plantedPointerAuditThenWrite(ctx context.Context) error {
	s.writeAuditEvent(ctx, "x.done", nil, nil, "")
	return s.db.CreateThing(ctx)
}

// must NOT report: a pointer field that is not a storage handle.
func (p *plainPtrSvc) plantedPointerNotAHandle(ctx context.Context) error {
	if err := p.CreateThing(ctx); err != nil {
		return err
	}
	return p.UpdateOther(ctx)
}
`

func TestAtomicityGuard_WalksPointerTypedStorageField(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": plantedPointerFieldSource})
	files := []string{filepath.Join(root, "planted.go")}

	writeHits := map[string]bool{}
	for _, h := range scanAtomicityHits(t, files) {
		writeHits[h.fn] = true
	}
	if !writeHits["(*pointerSvc).plantedPointerTwoWrites"] {
		t.Errorf("plantedPointerTwoWrites makes 2 writes outside a transaction through a *storage.Storage field: the guard must report it")
	}
	if writeHits["(*plainPtrSvc).plantedPointerNotAHandle"] {
		t.Errorf("plantedPointerNotAHandle: a *string field is not a storage handle, the guard must not report it")
	}

	auditHits := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		auditHits[h.fn] = true
	}
	if !auditHits["(*pointerSvc).plantedPointerAuditThenWrite"] {
		t.Errorf("plantedPointerAuditThenWrite writes a success audit event before a write through a *storage.Storage field: the guard must report it")
	}
}
