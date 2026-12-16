package guards

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestAtomicityGuard_WalksFreeFunctions plants free functions that take a storage.Storage
// (GUARD-ATOMICITY-BLINDSPOTS-2 item 3). The write-count scan has walked such functions
// since #5533; the escape and audit-before-write scans read methods only, so each
// "must report" function below was invisible to them. The fixture sits under this
// package's testdata, which counts as a widened root (internal/core/...).
func TestAtomicityGuard_WalksFreeFunctions(t *testing.T) {
	t.Parallel()
	files := []string{filepath.Join(srcpath.PkgDir(), "testdata", "atomicityfree", atomicityFreeFixture("planted"))}
	key := func(fn string) string { return "internal/core/guards/testdata/atomicityfree:" + fn }

	escapes := map[string]bool{}
	for _, h := range scanEscapeHits(t, files) {
		if !h.widened {
			t.Errorf("%s: a free-function escape must be report-only (widened), it was blocking", h.fn)
		}
		escapes[h.fn] = true
	}
	if !escapes[key("plantedFreeEscape")] {
		t.Errorf("plantedFreeEscape calls the outer handle inside its own WithTransaction closure: the guard must report it")
	}
	for _, fn := range []string{"plantedFreeOneTx", "plantedFreeShadowed", "plantedNoHandle"} {
		if escapes[key(fn)] {
			t.Errorf("%s: the closure uses only its own tx (or the function has no handle): the guard must not report an escape", fn)
		}
	}

	audits := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		if !h.widened {
			t.Errorf("%s: a free-function audit hit must be report-only (widened), it was blocking", h.fn)
		}
		audits[h.fn] = true
	}
	for _, fn := range []string{"plantedFreeAuditThenWrite", "plantedFreeAuditThenHelper"} {
		if !audits[key(fn)] {
			t.Errorf("%s writes a success audit event before a later write through the same handle: the guard must report it", fn)
		}
	}
	for _, fn := range []string{"plantedFreeFailureAudit", "plantedFreeWriteThenAudit", "plantedNoHandle", "plantedFreeOneTx"} {
		if audits[key(fn)] {
			t.Errorf("%s: a failure event, an audit written last, or no handle: the guard must not report audit-before-write", fn)
		}
	}
}

// atomicityFreeFixture names a fixture file under testdata/atomicityfree. It is a ".src"
// file, not ".go": it cannot compile (it uses storage.Storage without importing it), so
// golangci-lint and the repo's other .go walkers must not see it; the suffix is appended
// so the name is not a bare file-name literal either.
func atomicityFreeFixture(base string) string { return base + ".src" }
