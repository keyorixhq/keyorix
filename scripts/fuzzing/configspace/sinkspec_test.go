package configspace

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/sinkspec"
)

// The declaration must agree with the real loader on values whose verdict does not depend on
// other settings (sqlite/local load clean; an out-of-list value is refused), otherwise the spec
// has drifted from the product and would excuse or flag the wrong thing.
func TestStorageTypeSinkSpecAgreesWithLoader(t *testing.T) {
	m, err := LoadModel()
	if err != nil {
		t.Fatal(err)
	}
	spec := StorageTypeSinkSpec(m)
	for _, c := range []struct {
		val          string
		wantRejected bool
	}{
		{"sqlite", false}, {"local", false}, {"mysql", true}, {"SQLITE", true}, {fuzzCanary, true},
	} {
		verdict, _ := loadAndValidate(t, "storage:\n  type: "+c.val+"\n  database:\n    path: keyorix.db\n")
		rejected := verdict != ""
		if rejected != c.wantRejected {
			t.Fatalf("premise: loader verdict for %q: rejected=%v want %v", c.val, rejected, c.wantRejected)
		}
		o, _ := spec.Classify(sinkspec.Input{Enums: map[string]string{"storage.type": c.val}}, rejected)
		if o.IsFinding() {
			t.Errorf("spec and loader disagree on %q: %v", c.val, o)
		}
		if c.wantRejected && o != sinkspec.ExpectedRejection {
			t.Errorf("%q: refusal not classified as expected: %v", c.val, o)
		}
	}
	// both unsafe directions stay findings
	if o, _ := spec.Classify(sinkspec.Input{Enums: map[string]string{"storage.type": fuzzCanary}}, false); !o.IsFinding() {
		t.Error("an accepted out-of-enum value was excused")
	}
	if o, _ := spec.Classify(sinkspec.Input{Enums: map[string]string{"storage.type": "sqlite"}}, true); !o.IsFinding() {
		t.Error("a rejected in-enum value was excused")
	}
	if strings.Contains(sinkspec.Summary(spec.Violates(sinkspec.Input{Enums: map[string]string{"storage.type": fuzzCanary}})), fuzzCanary) {
		t.Error("violation text echoes the input")
	}
}
