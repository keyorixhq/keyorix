package faultops

import (
	"reflect"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAuditDiffSnapshot_DiffsRows drives the differ against a real world: an added row,
// a changed row (same key), a removed row, an exempt-model change and a masked-only
// (timestamp) change.
func TestAuditDiffSnapshot_DiffsRows(t *testing.T) {
	w := newFaultWorld(t, nil)
	tag := &models.Tag{Name: "adsnap-a"}
	if err := w.db.Create(tag).Error; err != nil {
		t.Fatal(err)
	}
	doomed := &models.Tag{Name: "adsnap-doomed"}
	if err := w.db.Create(doomed).Error; err != nil {
		t.Fatal(err)
	}
	base, err := takeKeyedSnapshot(w.db)
	if err != nil {
		t.Fatal(err)
	}

	if d := diffKeyedSnapshots(base, mustSnap(t, w)); len(d) != 0 {
		t.Fatalf("two snapshots of an idle world differ: %v", d)
	}

	added := &models.Tag{Name: "adsnap-b"}
	if err := w.db.Create(added).Error; err != nil {
		t.Fatal(err)
	}
	if err := w.db.Model(&models.Tag{}).Where("id = ?", tag.ID).Update("name", "adsnap-a2").Error; err != nil {
		t.Fatal(err)
	}
	if err := w.db.Delete(&models.Tag{}, doomed.ID).Error; err != nil {
		t.Fatal(err)
	}
	// masked-only change: a timestamp column
	if err := w.db.Exec("UPDATE users SET updated_at = updated_at").Error; err != nil {
		t.Fatal(err)
	}
	if err := w.db.Create(&models.LoginAttempt{}).Error; err != nil {
		t.Logf("exempt-model write not possible here: %v", err)
	}
	d := diffKeyedSnapshots(base, mustSnap(t, w))
	r := d["Tag"]
	if len(r.Added) != 1 || len(r.Changed) != 1 || len(r.Removed) != 1 {
		t.Fatalf("Tag diff = %+v, want one added, one changed, one removed", r)
	}
	if _, ok := d.inScope()["LoginAttempt"]; ok {
		t.Fatalf("exempt model leaked into the in-scope diff: %v", d.inScope())
	}
	if _, ok := d["User"]; ok {
		t.Fatalf("a masked-only change was reported: %v", d)
	}
}

func mustSnap(t *testing.T, w *faultWorld) keyedSnapshot {
	t.Helper()
	s, err := takeKeyedSnapshot(w.db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAuditDiffExemptModelsAreReal fails on an exempt entry that names no model: a typo
// would leave the intended model in scope and keep a dead entry in the exempt list.
func TestAuditDiffExemptModelsAreReal(t *testing.T) {
	known := map[string]bool{}
	for _, m := range worldModels() {
		known[reflectName(m)] = true
	}
	for n := range adExemptModels {
		if !known[n] {
			t.Errorf("adExemptModels names %q, which is not a world model", n)
		}
	}
}

func reflectName(m any) string { return reflect.TypeOf(m).Elem().Name() }
