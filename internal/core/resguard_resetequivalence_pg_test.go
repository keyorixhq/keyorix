package core

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// TestCoreSeqReset_SameStateAsTruncateCascade runs the fuzzer's real write surface
// (seedResetSoundnessWorld + dirtyCoreOps) in two identically-built PostgreSQL
// worlds, resets one with World.Reset(coreSeqResetTables) and the other with the
// TRUNCATE ... CASCADE statement Reset used to issue, then requires an equal
// digest over EVERY live table of the production schema: row counts (including
// unlisted tables such as system_metadata, which neither statement touches) and
// every sequence's last value (neither statement restarts identity).
func TestCoreSeqReset_SameStateAsTruncateCascade(t *testing.T) {
	var worlds []*fuzzworld.World
	for _, name := range []string{"coreseqeq_reset", "coreseqeq_trunc"} {
		db := fuzzworld.OpenPostgres(t, name)
		if db == nil {
			t.Skipf("%s not set", fuzzworld.PGDSNEnv)
		}
		fuzzworld.Bootstrap(t, db)
		worlds = append(worlds, &fuzzworld.World{Backend: fuzzworld.BackendPostgres, DB: db})
	}
	viaReset, viaTruncate := worlds[0], worlds[1]

	for _, w := range worlds {
		c, projID, envID := seedResetSoundnessWorld(t, w, nil)
		dirtyCoreOps(t, c, projID, envID)
	}
	live, err := fuzzworld.LiveTables(viaReset)
	if err != nil {
		t.Fatalf("live tables: %v", err)
	}
	dirty, err := fuzzworld.Digest(viaReset, live)
	if err != nil {
		t.Fatalf("dirty digest: %v", err)
	}
	populated := 0
	for _, n := range dirty.Rows {
		if n > 0 {
			populated++
		}
	}
	if populated < 8 {
		t.Fatalf("precondition: only %d tables hold rows after the core ops; the test would prove little", populated)
	}

	if err := viaReset.Reset(coreSeqResetTables); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	stmt := "TRUNCATE TABLE " + strings.Join(coreSeqResetTables, ", ") + " CASCADE"
	if err := viaTruncate.DB.Exec(stmt).Error; err != nil {
		t.Fatalf("reference TRUNCATE: %v", err)
	}

	got, err := fuzzworld.Digest(viaReset, live)
	if err != nil {
		t.Fatalf("digest after Reset: %v", err)
	}
	want, err := fuzzworld.Digest(viaTruncate, live)
	if err != nil {
		t.Fatalf("digest after TRUNCATE: %v", err)
	}
	if ok, diff := got.Equal(want); !ok {
		t.Fatalf("state after Reset differs from TRUNCATE ... CASCADE: %s", diff)
	}
	// system_metadata is unlisted but carries the statement-level role/permission
	// generation counter: DELETE and TRUNCATE each bump it once per listed table.
	if g, r := systemMetadataDump(t, viaReset), systemMetadataDump(t, viaTruncate); g != r {
		t.Errorf("system_metadata after Reset differs from after TRUNCATE ... CASCADE:\n reset:    %s\n truncate: %s", g, r)
	}
	for _, tbl := range coreSeqResetTables {
		if got.Rows[tbl] != 0 {
			t.Errorf("listed table %s holds %d rows after Reset", tbl, got.Rows[tbl])
		}
	}
	if n := viaReset.ResetFallbacks(); n != 0 {
		t.Errorf("coreSeqResetTables needed the TRUNCATE fallback %d time(s): an unlisted table references a listed one", n)
	}
}

// systemMetadataDump renders system_metadata as sorted key=value pairs, leaving
// out updated_at (a wall-clock column).
func systemMetadataDump(t *testing.T, w *fuzzworld.World) string {
	t.Helper()
	var rows []struct{ Key, Value string }
	if err := w.DB.Raw("SELECT key, value FROM system_metadata ORDER BY key").Scan(&rows).Error; err != nil {
		t.Fatalf("read system_metadata: %v", err)
	}
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, r.Key+"="+r.Value)
	}
	return strings.Join(parts, ",")
}
