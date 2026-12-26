package keyfiles

// Tests that pin behaviour gremlins' mutants of this package left alive
// (RELEASE-MUTATION-CHECKS-DEC-1): each names the mutant it kills.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// adopt_deferred.go `len(st.Leftovers) > 0`: with no staging file the adoption
// reason must not claim that staging files were left out.
func TestAdoptProvenKeySet_NoStagingFiles_ReasonNamesNoLeftovers(t *testing.T) {
	dir := t.TempDir()
	enc := passwordSetConfig()
	writeSetWithoutManifest(t, dir, enc)

	res, err := AdoptProvenKeySet(enc, dir, ManifestFS{})
	if err != nil {
		t.Fatalf("AdoptProvenKeySet: %v", err)
	}
	if len(res.Adopted) != 2 {
		t.Fatalf("result = %+v, want the salt and DEK adopted", res)
	}
	if strings.Contains(res.AdoptReason, "staging files") || strings.Contains(res.AdoptReason, "left out") {
		t.Errorf("AdoptReason = %q, must not mention staging files when there are none", res.AdoptReason)
	}
}

// manifest.go `gen := m.Generation + 1`: each commit advances the generation by
// exactly one and stamps the changed files with it.
func TestSetWriter_CommitAdvancesGenerationByOne(t *testing.T) {
	dir := t.TempDir()
	enc := passwordSetConfig()
	provisionGeneration(t, dir, enc)

	m, err := LoadManifest(filepath.Join(dir, ManifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	if m.Generation != 1 {
		t.Fatalf("first commit: generation = %d, want 1", m.Generation)
	}
	for name, e := range m.Files {
		if e.Generation != 1 || e.Operation != OpFirstBoot {
			t.Errorf("%s = %+v, want generation 1 by %s", name, e, OpFirstBoot)
		}
	}

	w, err := NewSetWriter(enc, dir)
	if err != nil {
		t.Fatal(err)
	}
	dek := filepath.Join(dir, "dek.key")
	if err := os.WriteFile(dek, []byte("new dek content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.CommitManifestFromDisk(OpAdopted, dek); err != nil {
		t.Fatal(err)
	}
	m, err = LoadManifest(filepath.Join(dir, ManifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	if m.Generation != 2 || m.Files["dek.key"].Generation != 2 {
		t.Fatalf("second commit: generation = %d, dek entry = %+v, want 2", m.Generation, m.Files["dek.key"])
	}
	if m.Files["kek.salt"].Generation != 1 {
		t.Errorf("the untouched salt must keep generation 1, got %+v", m.Files["kek.salt"])
	}
}

// reconcile.go `len(st.Unrecorded) > 0`: a coherent, fully recorded set is left
// untouched: no adoption, no warning, and the manifest is not rewritten.
func TestReconcileKeySet_FullyRecordedSet_IsNotRewritten(t *testing.T) {
	dir := t.TempDir()
	enc := passwordSetConfig()
	provisionGeneration(t, dir, enc)
	manifest := filepath.Join(dir, ManifestFileName)
	before, err := os.ReadFile(manifest) // #nosec G304 -- t.TempDir() path
	if err != nil {
		t.Fatal(err)
	}

	res, err := ReconcileKeySet(enc, dir, ManifestFS{})
	if err != nil {
		t.Fatalf("ReconcileKeySet: %v", err)
	}
	if len(res.Adopted) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("result = %+v, want nothing adopted and no warnings", res)
	}
	after, err := os.ReadFile(manifest) // #nosec G304 -- t.TempDir() path
	if err != nil || string(after) != string(before) {
		t.Fatalf("the manifest of a fully recorded set was rewritten (%v)", err)
	}
}

// reconcile.go `salt != ""` and `serr == nil`: a salt staging file left over
// from an interrupted key operation gets the line that says `admin backup`
// refuses until it is cleared, not the generic "can be deleted" one.
func TestReconcileKeySet_SaltPendingLeftover_NamesTheClearCommand(t *testing.T) {
	dir := t.TempDir()
	enc := passwordSetConfig()
	provisionGeneration(t, dir, enc)
	if err := os.WriteFile(filepath.Join(dir, "kek.salt.pending"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ReconcileKeySet(enc, dir, ManifestFS{})
	if err != nil {
		t.Fatalf("ReconcileKeySet: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "clear-stale-salt-pending") || !strings.Contains(joined, "`admin backup` will refuse") {
		t.Fatalf("warnings = %q, want the salt staging file to name the clear command and the backup refusal", res.Warnings)
	}
}

// A DEK staging file is named as a DEK operation's leftover (the crash recovery
// that runs next promotes it, refuses to start or moves it aside, and never
// deletes it), not as a generic staging file that can be deleted.
func TestReconcileKeySet_DEKPendingLeftover_IsClassifiedAsDEKOperation(t *testing.T) {
	dir := t.TempDir()
	enc := passwordSetConfig()
	provisionGeneration(t, dir, enc)
	pending := filepath.Join(dir, "dek.key.pending")
	if err := os.WriteFile(pending, []byte("staged dek"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ReconcileKeySet(enc, dir, ManifestFS{})
	if err != nil {
		t.Fatalf("ReconcileKeySet: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "interrupted DEK operation") {
		t.Fatalf("warnings = %q, want the DEK staging file classified as an interrupted DEK operation", res.Warnings)
	}
	if strings.Contains(joined, "can be deleted") {
		t.Errorf("warnings = %q, a DEK staging file must not be offered for deletion", res.Warnings)
	}
	// The recovery outcomes the line must name: promote, refuse, move aside. The
	// old "promotes or discards" wording promised a discard that never happens.
	for _, want := range []string{"promotes it", "refuses to start", "moves it aside", "never deleted"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %q, want the DEK staging file line to name %q", res.Warnings, want)
		}
	}
	if strings.Contains(joined, "discard") {
		t.Errorf("warnings = %q, crash recovery never discards a pending DEK", res.Warnings)
	}
}
