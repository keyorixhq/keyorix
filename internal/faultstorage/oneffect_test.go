package faultstorage

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestFaultyStorage_OnEffect_RunsAfterTheEffectBeforeTheError pins the hook
// server/faultops cancels the request context from (cancel-after-effect): it
// runs once, only for a fired KindEffectThenError, after the real call's effect
// is in the store and before the caller gets the injected error, without the
// wrapper's lock held. Covers a generated method and the hand-written
// WithTransaction.
func TestFaultyStorage_OnEffect_RunsAfterTheEffectBeforeTheError(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		kind FaultKind
		call func(w *FaultyStorage) error
		hook int
	}{
		{"generated method", KindEffectThenError, func(w *FaultyStorage) error {
			_, err := w.CreateProject(ctx, &models.Project{Name: "p"})
			return err
		}, 1},
		{"WithTransaction", KindEffectThenError, func(w *FaultyStorage) error {
			return w.WithTransaction(ctx, func(tx storage.Storage) error {
				_, err := tx.CreateProject(ctx, &models.Project{Name: "p"})
				return err
			})
		}, 1},
		{"plain error does not run it", KindError, func(w *FaultyStorage) error {
			_, err := w.CreateProject(ctx, &models.Project{Name: "p"})
			return err
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real, db := newFaultTestReal(t)
			w := NewFaultyStorage(real, nil)
			method := "CreateProject"
			if tc.name == "WithTransaction" {
				method = "WithTransaction"
			}
			ran := 0
			var rowsAtHook int64 = -1
			w.OnEffect(func() {
				ran++
				_ = db.Model(&models.Project{}).Count(&rowsAtHook).Error
				_ = w.Fired() // takes the lock: deadlocks if the hook ran under it
			})
			w.Arm(&FaultSpec{Method: method, NthCall: 1, Kind: tc.kind, Err: errRedProof})
			if err := tc.call(w); !errors.Is(err, errRedProof) {
				t.Fatalf("err = %v, want the injected error", err)
			}
			if ran != tc.hook {
				t.Fatalf("hook ran %d times, want %d", ran, tc.hook)
			}
			if tc.hook == 1 && rowsAtHook != 1 {
				t.Fatalf("projects when the hook ran = %d, want 1 (the effect lands first)", rowsAtHook)
			}
		})
	}
}
