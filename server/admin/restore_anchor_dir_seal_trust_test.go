package admin

// REVFIX-6278-1 L3 follow-up (ADMIN-KEYWRITERS-2): the two spots of `admin
// restore --anchor-dir` that had no test of their own.
//
//   - Which foreign-key anchor is checked. classifyRestoreAnchors keeps one
//     anchor signed under another key version, the one with the highest head
//     id. A lower file in the same directory must not hide a higher one.
//   - How much the archive's seal records are trusted. The restore authenticates
//     an anchor under the seal lists the archive holds, so the records decide
//     which anchors count. A record that does not parse is refused; a record
//     whose MAC was forged is pinned below.
//
// Not t.Parallel(): package-level cobra flag vars and chdir (raEnv).

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two foreign-key anchors in one directory: the one past the archive's head is
// still named, whatever the order of the files and whatever sits below it.
func TestAdminRestore_AnchorDir_ForeignEpoch_LowerFileDoesNotMaskHigher(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t)

		dir := t.TempDir()
		writeBundle(t, dir, "a-low.json", foreignEpochBundle(2))
		high := writeBundle(t, dir, "b-high.json", foreignEpochBundle(500))
		writeBundle(t, dir, "c-low.json", foreignEpochBundle(3))
		setRestoreAnchorDirs(t, dir)
		_, err := e.restore(t, archive)
		require.Error(t, err, "the highest foreign anchor is past the archive's head")
		assert.Contains(t, err.Error(), "INDETERMINATE")
		assert.Contains(t, err.Error(), high, "the refusal names the highest foreign anchor")
		e.requireNothingRestored(t)
	})
}

// A seal record of the archive that does not parse is not a seal list: the
// restore refuses, naming the records, and writes nothing. A forged line must
// never be skipped, because the anchors would then be read under a shorter list.
func TestAdminRestore_MalformedSealRecord_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.sealLoss(t)
		ctx := context.Background()
		val, found, err := e.st.GetSystemMetadata(ctx, auditSealsMetadataKey)
		require.NoError(t, err)
		require.True(t, found, "precondition: the source holds a seal record")
		require.NoError(t, e.st.SetSystemMetadata(ctx, auditSealsMetadataKey, val+"\n"+"aseal-v1\x1fnot-a-record\x1fv1\x1f"+strings.Repeat("0", 64)))
		archive := e.backup(t)

		_, err = e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the archive's audit seal records")
		e.requireNothingRestored(t)
	})
}

// A well-formed seal record whose MAC was forged parses (the offline parser
// does not check MACs), so the restore must not rely on parsing alone: the
// verification of the staged database, which checks every record under the
// archive's checkpoint key, refuses it before anything is installed.
func TestAdminRestore_ForgedSealRecordMAC_RefusedBeforeInstall(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.sealLoss(t)
		ctx := context.Background()
		val, found, err := e.st.GetSystemMetadata(ctx, auditSealsMetadataKey)
		require.NoError(t, err)
		require.True(t, found, "precondition: the source holds one seal record")
		parts := strings.Split(val, "\x1f")
		require.Len(t, parts, 4, "precondition: one aseal-v1 line")
		parts[3] = strings.Repeat("0", 64)
		require.NoError(t, e.st.SetSystemMetadata(ctx, auditSealsMetadataKey, strings.Join(parts, "\x1f")))
		archive := e.backup(t)

		_, err = e.restore(t, archive)
		require.Error(t, err, "a seal record that fails its signature is not a trusted seal list")
		assert.Contains(t, err.Error(), "fails its signature under the supplied checkpoint key")
		e.requireNoRowsLoaded(t)
	})
}

// requireNoRowsLoaded: a restore refused inside the load leaves no restored
// rows. SQLite never creates the database file; PostgreSQL has its schema by
// then, so the check is that the audit trail holds nothing the archive carried.
func (e *raEnv) requireNoRowsLoaded(t *testing.T) {
	t.Helper()
	if e.backend != "postgres" {
		e.requireNothingRestored(t)
		return
	}
	var tables, rows int64
	db := pgAdminRawOpen(t, e.dstDSN)
	require.NoError(t, db.Raw("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_events'").Scan(&tables).Error)
	if tables == 0 {
		return
	}
	// The refusal itself is recorded in the target's trail where the database exists.
	require.NoError(t, db.Raw("SELECT count(*) FROM audit_events WHERE event_type <> 'admin.restore_refused'").Scan(&rows).Error)
	require.Zero(t, rows, "a refused restore must not have loaded the archive's audit trail")
}
