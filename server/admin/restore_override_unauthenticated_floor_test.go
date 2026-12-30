package admin

// RESTORE-ANCHOR-FLOOR-1 (#6329): an anchor file that is not authenticated
// against the restored key (signed under another key version, or under a seal
// list the archive does not hold) takes part in the --allow-rollback refusal
// and in the override text, but it must never set the restored audit id floor:
// a planted file with a head id near 2^63-1 would otherwise move the
// audit_events id sequence there and every audited write would fail closed.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"context"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const plantedHeadID = uint64(math.MaxInt64 - 2)

func TestCheckRollbackProtection_UnauthenticatedAnchorNeverSetsAuditIDFloor(t *testing.T) {
	resetBackupRestoreFlags(t)
	archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 80, HeadID: 100, HeadHash: "aa", KeyVersion: "v1"}, "sig")
	// The authenticated maximum: the newest anchor under the archive's key and
	// seal list certifies #140.
	newest := &restoreAnchorFile{path: "newest.json", dir: "d", cp: &auditverify.Checkpoint{ChainedEvents: 140, HeadID: 140, HeadHash: "bb", KeyVersion: "v1"}}
	planted := &auditverify.Checkpoint{ChainedEvents: 150, HeadID: plantedHeadID, HeadHash: "ee", KeyVersion: "v0"}

	for _, tc := range []struct {
		name    string
		anchors *restoreAnchors
	}{
		{"foreign anchor", &restoreAnchors{newest: newest, foreign: &restoreAnchorFile{path: "f.json", dir: "d", cp: planted}}},
		{"unbound anchor", &restoreAnchors{newest: newest, unbound: &restoreAnchorFile{path: "u.json", dir: "d", cp: planted}}},
		{"both", &restoreAnchors{newest: newest, foreign: &restoreAnchorFile{path: "f.json", dir: "d", cp: planted},
			unbound: &restoreAnchorFile{path: "u.json", dir: "d", cp: planted}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "secrets.db")
			restoreAllowRollback = true
			out, err := checkRollbackProtectionAnchored(archive, dbPath, 0, 100, 0, tc.anchors)
			require.NoError(t, err)
			assert.True(t, out.overrodeRollback)
			assert.Equal(t, int64(140), out.auditIDFloor, "the floor is the authenticated maximum, not the planted head")
			assert.Equal(t, int64(plantedHeadID), out.knownHead, "the unauthenticated head keeps its place in the override text")
		})
	}
}

// The restore itself, on SQLite and PostgreSQL: with a planted anchor of a
// huge head id and --allow-rollback, the restored trail keeps ids near the
// archive's head and a server can still write an audit row.
func TestRestoreAllowRollback_UnauthenticatedAnchorDoesNotMoveAuditIDSequence(t *testing.T) {
	for _, kind := range []string{"foreign", "unbound"} {
		t.Run(kind, func(t *testing.T) {
			raRun(t, func(t *testing.T, e *raEnv) {
				e.events(t, 10)
				archiveHead := uint64(e.checkpoint(t).HeadID)
				archive := e.backup(t)
				keyVersion := e.keyVersion(t)

				dir := t.TempDir()
				var planted string
				switch kind {
				case "foreign":
					b := foreignEpochBundle(plantedHeadID)
					planted = writeBundle(t, dir, "anchor-planted.json", b)
				default:
					cp := &auditverify.Checkpoint{ChainedEvents: 8, HeadID: plantedHeadID, HeadHash: strings.Repeat("b", 64), KeyVersion: keyVersion,
						Seals: 1, SealDigest: strings.Repeat("c", 64)}
					planted = writeBundle(t, dir, "anchor-planted.json", &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents,
						HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: auditverify.SignCheckpoint(cp, e.ckptKey)})
				}
				setRestoreAnchorDirs(t, dir)

				_, err := e.restore(t, archive)
				require.Error(t, err, "the planted anchor is still a refusal without --allow-rollback")
				assert.Contains(t, err.Error(), planted)
				e.requireNothingRestored(t)

				restoreAllowRollback = true
				t.Cleanup(func() { restoreAllowRollback = false })
				out, err := e.restore(t, archive)
				require.NoError(t, err, "output:\n%s", out)

				var maxID int64
				require.NoError(t, e.rawDB(t, e.dstCfgPath).Raw("SELECT COALESCE(MAX(id), 0) FROM audit_events").Scan(&maxID).Error)
				assert.Less(t, maxID, int64(archiveHead)+1000, "the restore's own audit rows must not sit near the planted head #%d", plantedHeadID)

				cfg, err := config.Load(e.dstCfgPath)
				require.NoError(t, err)
				_, st := e.startDst(t, cfg, keyVersion)
				ok := true
				require.NoError(t, st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "secret.read",
					Description: "written after the restore", Success: &ok, EventTime: time.Now().UTC()}),
					"an audited write after the restore must succeed")
			})
		})
	}
}
