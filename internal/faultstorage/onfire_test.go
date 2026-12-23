package faultstorage

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestFaultyStorage_OnFire_RunsOnceAtTheFiringCallBeforeItsEffect pins the hook
// the persist oracle takes crash images from: it runs exactly once, on the call
// that fires, with that call's record, before the call reaches the store, and
// without the wrapper's lock held (the hook may use the wrapper itself).
func TestFaultyStorage_OnFire_RunsOnceAtTheFiringCallBeforeItsEffect(t *testing.T) {
	ctx := context.Background()
	real, db := newFaultTestReal(t)
	w := NewFaultyStorage(real, nil)

	var got []CallRecord
	var rowsAtFire int64 = -1
	w.OnFire(func(rec CallRecord) {
		got = append(got, rec)
		_ = db.Model(&models.Project{}).Count(&rowsAtFire).Error
		_ = w.Fired() // takes the lock: deadlocks if the hook ran under it
	})
	w.Arm(&FaultSpec{Method: "CreateProject", NthCall: 2, Kind: KindPanic, Err: errRedProof})

	if _, err := w.CreateProject(ctx, &models.Project{Name: "a"}); err != nil {
		t.Fatalf("first CreateProject: %v", err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatalf("second CreateProject did not panic")
			}
		}()
		_, _ = w.CreateProject(ctx, &models.Project{Name: "b"})
	}()
	if _, err := w.CreateProject(ctx, &models.Project{Name: "c"}); err != nil {
		t.Fatalf("third CreateProject: %v", err)
	}

	if len(got) != 1 {
		t.Fatalf("hook ran %d times, want 1", len(got))
	}
	if rec := got[0]; rec.Method != "CreateProject" || !rec.Fired || rec.Kind != KindPanic || rec.Seq != 2 {
		t.Fatalf("hook record = %+v, want CreateProject seq 2 fired KindPanic", rec)
	}
	if rowsAtFire != 1 {
		t.Fatalf("projects at fire = %d, want 1 (only the first call's effect)", rowsAtFire)
	}
}
