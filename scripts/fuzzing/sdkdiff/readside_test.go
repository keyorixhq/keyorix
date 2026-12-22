package sdkdiff

import (
	"path/filepath"
	"strings"
	"testing"
)

// The comparator must also see the read side: a list that drops its environment
// filter sends a different intent request and must be reported.
func TestPlantedDroppedScopeIsReported(t *testing.T) {
	sdks := findSDKs()
	if sdks == "" {
		t.Skip("no keyorix-sdks checkout (set SDKDIFF_SDKS_DIR): the planted-difference check needs the Go SDK sources")
	}
	spec := loadSpec(t)
	raw, _ := allLegs(t)
	seq, err := Generate(spec, Params{Flow: 1})
	if err != nil {
		t.Fatal(err)
	}
	planted := goLeg(t, copyGoSDK(t, filepath.Join(sdks, "go"), func(s string) string {
		const frag = "&environment_id=%d&page="
		if !strings.Contains(s, frag) {
			t.Fatalf("the Go SDK's list request no longer carries %q; update the check", frag)
		}
		return strings.Replace(s, frag, "&dropped_env=%d&page=", 1)
	}))
	ref, control := runSequence(t, spec, seq, raw), runSequence(t, spec, seq, raw)
	var hit bool
	for _, f := range Compare(ref, runSequence(t, spec, seq, planted), control) {
		if f.Class == SDKDiverges && f.Step == 1 && strings.Contains(f.Detail, "listSecrets") {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("a list without its environment filter was not reported as SDK-DIVERGES on the list step")
	}
}
