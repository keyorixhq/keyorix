package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// BUNDLE-DEST-ROLLBACK-1: a user who can write --dest replaces the manifest record of the last
// import (release T2) by the record of an older, validly signed import (release T1 < T2) and
// leaves the install-state record outside --dest alone. The record still verifies, so before
// this fix the licence was judged no earlier than T1 instead of T2.

// swappedDest imports 1.1.0 (released t1) and then 1.2.0 (released t2) into a fresh --dest and
// puts the manifest record of the 1.1.0 import back in place of the 1.2.0 one.
func swappedDest(t *testing.T, f *bundleCLIFixture, t1, t2 time.Time) string {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "stage")
	rec := filepath.Join(dest, ".keyorix-manifest.signed")
	if _, _, err := f.importInto(dest, f.bundle("1.1.0", t1, map[string]string{"charts/a.tgz": "a1"})); err != nil {
		t.Fatalf("premise import 1.1.0: %v", err)
	}
	older, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.importInto(dest, f.bundle("1.2.0", t2, map[string]string{"charts/a.tgz": "a2"})); err != nil {
		t.Fatalf("premise import 1.2.0: %v", err)
	}
	if err := os.WriteFile(rec, older, 0o600); err != nil {
		t.Fatal(err)
	}
	return dest
}

// TestBundleImportLicence_SwappedOlderRecordKeepsFloor: the swap no longer lowers the licence
// floor: a licence whose grace ran out between T1 and T2 stays refused on a clock set back to
// before T1, and the refusal names the install-state record as the source of the floor.
func TestBundleImportLicence_SwappedOlderRecordKeepsFloor(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	t1, t2 := floorT.Add(-60*24*time.Hour), floorT.Add(-10*24*time.Hour)
	dest := swappedDest(t, f, t1, t2)
	if got, ok := bundleverify.VerifiedReleasedAt(dest, mustRegistry(t)); !ok || !got.Equal(t1) {
		t.Fatalf("premise: the swapped-in record verifies and names T1, got %v %v", got, ok)
	}

	setBundleVar(t, &bundleBuildFloor, func() time.Time { return licenseverify.MinTimeFloor })
	useLicence(t, floorT.Add(-400*24*time.Hour), floorT.Add(-50*24*time.Hour)) // grace over at T-36d: after T1, before T2
	setBundleVar(t, &bundleLicenseNow, func() time.Time { return floorT.Add(-300 * 24 * time.Hour) })
	bundleImportDest = dest
	_, err := checkLicence(t)
	if err == nil {
		t.Fatal("an older verified record swapped into --dest lowered the licence floor from T2 to T1: " +
			"a licence expired before T2 was granted")
	}
	for _, want := range []string{"expired", "set back", "the release date recorded outside --dest", t2.Format(time.RFC3339)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal must contain %q: %v", want, err)
		}
	}
}

// TestBundleImport_SwappedOlderRecordImportsNothing pins what the import itself does with the
// swapped --dest (unchanged by this fix): the older bundle is refused as a downgrade without
// --allow-older-bundle, and with it, and a newer bundle is refused because the record no longer
// names the installed version. Nothing is staged either way.
func TestBundleImport_SwappedOlderRecordImportsNothing(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	t1, t2 := floorT.Add(-60*24*time.Hour), floorT.Add(-10*24*time.Hour)
	dest := swappedDest(t, f, t1, t2)
	older := f.bundle("1.1.0", t1, map[string]string{"charts/a.tgz": "a1"})

	for _, allowOlder := range []bool{false, true} {
		bundleImportAllowOlder = allowOlder
		if _, _, err := f.importInto(dest, older); err == nil {
			t.Fatalf("--allow-older-bundle=%v: the older bundle must be refused as a downgrade below the marker", allowOlder)
		}
	}
	bundleImportAllowOlder = false
	if b, err := os.ReadFile(filepath.Join(dest, "charts", "a.tgz")); err != nil || string(b) != "a2" {
		t.Fatalf("the 1.2.0 component must stay in place, got %q, %v", b, err)
	}

	_, _, err := f.importInto(dest, f.bundle("1.3.0", floorT, map[string]string{"charts/a.tgz": "a3", "charts/new.tgz": "n"}))
	if !errors.Is(err, bundleverify.ErrPreviousManifest) {
		t.Fatalf("a newer bundle over the swapped record must be refused with ErrPreviousManifest, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dest, "charts", "new.tgz")); !os.IsNotExist(serr) {
		t.Fatalf("the refused import must stage nothing, stat err %v", serr)
	}
}

func mustRegistry(t *testing.T) *trust.KeyRegistry {
	t.Helper()
	reg, err := bundleTrustRegistry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}
