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

// TestServerDockerfileTagBuildRefusesUndatedKey (D1): a v* image build refuses a key line
// without "@YYYY-MM-DD", naming the line, before go build. The nightly and local images (any
// other VERSION) embed no key and do not run the gate, so the same files still build there.
func TestServerDockerfileTagBuildRefusesUndatedKey(t *testing.T) {
	upd := testKeyLine(t, "upd-test") + "@2999-12-31"
	lic := testKeyLine(t, "lic-test")
	ldflags, out, err := runTrustKeysStep(t, "v1.2.3", []string{upd}, []string{lic})
	if err == nil || ldflags != "" {
		t.Fatalf("a tag build with an undated key must fail before go build (err=%v, ldflags=%q)\n%s", err, ldflags, out)
	}
	if !strings.Contains(out, "license.pub line 2: no validity end") {
		t.Errorf("the failure must name the undated line (line 2: after the header comment):\n%s", out)
	}
	if _, out, err := runTrustKeysStep(t, "main", []string{upd}, []string{lic}); err != nil {
		t.Fatalf("VERSION=main must still build with an undated key line (no gate, no key embedded): %v\n%s", err, out)
	}
}
