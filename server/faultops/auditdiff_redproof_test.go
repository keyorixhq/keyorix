package faultops

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func adTrue() *bool { b := true; return &b }

func adHas(fs []adFinding, c adClass) bool {
	for _, f := range fs {
		if f.Class == c {
			return true
		}
	}
	return false
}

func adPlanted(w *faultWorld, key string, mutating bool, run func(ctx context.Context) error) adStep {
	return adStep{Key: key, Mutating: mutating, Run: func(ctx context.Context) (opResult, error) {
		if err := run(ctx); err != nil {
			return opResult{}, err
		}
		return opResult{Success: true, Detail: "HTTP 200: planted"}, nil
	}}
}

// TestAuditDiffRedProof plants defects through a real world and watches the oracle
// flag each; the green controls prove the same plumbing stays quiet on correct behaviour.
func TestAuditDiffRedProof(t *testing.T) {
	ctx := context.Background()
	uid := uint(1)
	audit := func(w *faultWorld, ev *models.AuditEvent) error {
		return store.NewLocalStorage(w.db).LogAuditEvent(ctx, ev)
	}
	good := func() *models.AuditEvent {
		return &models.AuditEvent{EventType: "planted.created", UserID: &uid, ActorType: "user", Success: adTrue(), Description: "planted tag"}
	}

	t.Run("RED handler mutates without audit -> UNEXPLAINED-CHANGE", func(t *testing.T) {
		w := newFaultWorld(t, nil)
		o, err := adObserve(ctx, w, adPlanted(w, "PLANTED POST /tags", true, func(ctx context.Context) error {
			return w.db.Create(&models.Tag{Name: "planted-silent"}).Error
		}))
		if err != nil {
			t.Fatal(err)
		}
		if f := adClassify(o); !adHas(f, adUnexplainedChange) || adHas(f, adPhantomAudit) {
			t.Fatalf("findings = %v, want exactly UNEXPLAINED-CHANGE", f)
		}
	})
	t.Run("RED audit without mutation -> PHANTOM-AUDIT", func(t *testing.T) {
		w := newFaultWorld(t, nil)
		o, err := adObserve(ctx, w, adPlanted(w, "PLANTED POST /tags", true, func(ctx context.Context) error {
			return audit(w, good())
		}))
		if err != nil {
			t.Fatal(err)
		}
		if f := adClassify(o); !adHas(f, adPhantomAudit) || adHas(f, adUnexplainedChange) {
			t.Fatalf("findings = %v, want exactly PHANTOM-AUDIT", f)
		}
	})
	t.Run("GREEN mutation with audit -> no finding", func(t *testing.T) {
		w := newFaultWorld(t, nil)
		o, err := adObserve(ctx, w, adPlanted(w, "PLANTED POST /tags", true, func(ctx context.Context) error {
			if err := w.db.Create(&models.Tag{Name: "planted-loud"}).Error; err != nil {
				return err
			}
			return audit(w, good())
		}))
		if err != nil {
			t.Fatal(err)
		}
		if f := adClassify(o); len(f) != 0 {
			t.Fatalf("findings on a correct handler: %v (diff %s, audit %d)", f, o.Diff, len(o.Audit))
		}
	})
	t.Run("RED audit that names no actor -> UNEXPLAINED-CHANGE", func(t *testing.T) {
		w := newFaultWorld(t, nil)
		o, err := adObserve(ctx, w, adPlanted(w, "PLANTED POST /tags", true, func(ctx context.Context) error {
			if err := w.db.Create(&models.Tag{Name: "planted-anon"}).Error; err != nil {
				return err
			}
			ev := good()
			ev.UserID, ev.ActorType = nil, ""
			return audit(w, ev)
		}))
		if err != nil {
			t.Fatal(err)
		}
		if !adHas(adClassify(o), adUnexplainedChange) {
			t.Fatalf("an audit row with no actor explained a change")
		}
	})
	t.Run("RED tampered audit row -> CHAIN-BROKEN", func(t *testing.T) {
		w := newFaultWorld(t, nil)
		if err := audit(w, good()); err != nil {
			t.Fatal(err)
		}
		o, err := adObserve(ctx, w, adPlanted(w, "PLANTED POST /tamper", true, func(ctx context.Context) error {
			return w.db.Exec("UPDATE audit_events SET description = 'tampered' WHERE event_type = 'planted.created'").Error
		}))
		if err != nil {
			t.Fatal(err)
		}
		if !adHas(adClassify(o), adChainBroken) {
			t.Fatalf("a tampered audit row left the chain valid")
		}
	})
	t.Run("MISSING-DENY red and green", func(t *testing.T) {
		const key = "PLANTED POST /denied"
		adDenyRecordRequired[key] = "test"
		t.Cleanup(func() { delete(adDenyRecordRequired, key) })
		mk := func(rows []adAuditRow) adObservation {
			return adObservation{Step: adStep{Key: key, Mutating: true, ModelDenied: true},
				Result: opResult{Detail: "HTTP 403: nope"}, ChainValid: true, Audit: rows}
		}
		if f := adClassify(mk(nil)); !adHas(f, adMissingDeny) {
			t.Fatalf("a required deny record that is absent was not flagged: %v", f)
		}
		f := false
		if got := adClassify(mk([]adAuditRow{{ID: 1, EventType: "x.denied", Success: &f, UserID: &uid}})); len(got) != 0 {
			t.Fatalf("a present deny record was flagged: %v", got)
		}
		delete(adDenyRecordRequired, key)
		if got := adClassify(mk(nil)); len(got) != 0 {
			t.Fatalf("an op outside the registry was flagged: %v", got)
		}
	})
}
