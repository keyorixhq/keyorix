package deploy

import (
	"strings"
	"testing"
)

// TestServerDockerfileTagBuildRefusesDroppedKeyLine (T-04): a key file line the spec would drop
// (here a standby key with a stray ";") stops a v* image build before go build and names the
// line. Before the fix the spec dropped it with a warning and the gate passed on the other key.
func TestServerDockerfileTagBuildRefusesDroppedKeyLine(t *testing.T) {
	upd := testKeyLine(t, "upd-test") + "@2999-12-31"
	standby := testKeyLine(t, "upd-test-b") + "@2999-12-31;"
	lic := testKeyLine(t, "lic-test") + "@2999-12-31"
	ldflags, out, err := runTrustKeysStep(t, "v1.2.3", []string{upd, standby}, []string{lic})
	if err == nil || ldflags != "" {
		t.Fatalf("a tag build with a dropped key line must fail before go build (err=%v, ldflags=%q)\n%s", err, ldflags, out)
	}
	if !strings.Contains(out, "update.pub line 3:") {
		t.Errorf("the failure must name the line (line 3: after the header comment and the first key):\n%s", out)
	}
}
