// audit_witness_start_test.go — the server compares the database with the
// host's high-water witness file when it starts, not only at the next
// checkpoint write (CheckAuditWitnessAtStart). The witness exists only on
// SQLite installs, so these run on a real SQLite file (witnessHost).
package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// restart stops the server and starts it again on the same files, as a
// power cut and a restart do.
func (h *witnessHost) restart(t *testing.T) {
	t.Helper()
	h.close(t)
	h.open(t, true)
}

// plantWitness rewrites the witness file with its mark changed by mutate.
func plantWitness(t *testing.T, w string, mutate func(cp *models.AuditCheckpoint, b *auditSealBinding)) string {
	t.Helper()
	cp, b, sig, ok := parseAuditHighWaterSealed(readWitnessFile(t, w))
	require.True(t, ok)
	mutate(cp, &b)
	v := auditHighWaterValueSealed(cp, b, sig)
	require.NoError(t, writeFileAtomic0600(w, []byte(v)))
	return v
}

// assertStartFindsNothing: the start comparison refuses nothing, records no
// failure and leaves the witness as it was.
func assertStartFindsNothing(t *testing.T, c *KeyorixCore, w string) {
	t.Helper()
	ctx := context.Background()
	before, _ := os.ReadFile(w) // #nosec G304 -- test witness path
	why, err := c.CheckAuditWitnessAtStart(ctx)
	require.NoError(t, err)
	assert.Empty(t, why)
	after, _ := os.ReadFile(w) // #nosec G304 -- test witness path
	assert.Equal(t, string(before), string(after), "the start comparison never writes the witness")
	if c.AuditCheckpointsAvailable() {
		st, _, err := c.loadAuditVerifyStateUnobserved(ctx)
		require.NoError(t, err)
		assert.Nil(t, st.Failure, "nothing is recorded")
	}
}

// The database is behind its witness when the server starts (a copy put
// back here; committed transactions dropped from a damaged write-ahead log
// leave the same state). Before, nothing was recorded until the next
// checkpoint write; now the start records the refusal the checkpoint write
// would: a sticky failure with its in-chain event, the failure gauge at 1,
// the status broken, the witness untouched, no checkpoint written. Not
// parallel: it reads the process-wide failure gauge.
func TestAuditWitnessAtStart_DatabaseBehindIsRecordedBeforeServing(t *testing.T) {
	h := newWitnessHost(t)
	copyPath, witness := certifyAndCopy(t, h)
	h.rollBack(t, copyPath, true)
	ctx := context.Background()
	cpBefore, err := h.c.storage.LatestAuditCheckpoint(ctx)
	require.NoError(t, err)

	why, err := h.c.CheckAuditWitnessAtStart(ctx)
	require.NoError(t, err)
	assert.Contains(t, why, "certifies 14 events")
	assertWitnessRefusalRecorded(t, h, witness)
	assert.Equal(t, 1.0, testutil.ToFloat64(auditVerifyFailureRecorded), "the failure gauge pages")
	r := incrVerify(t, h.c)
	assert.Equal(t, AuditVerifyStatusBroken, r.Status)
	cpAfter, err := h.c.storage.LatestAuditCheckpoint(ctx)
	require.NoError(t, err)
	assert.Equal(t, cpBefore.ID, cpAfter.ID, "no checkpoint is written at start")

	// A second start records nothing new (the failure is sticky) and still
	// reports the refusal.
	h.restart(t)
	why, err = h.c.CheckAuditWitnessAtStart(ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, why)
	var n int64
	require.NoError(t, h.db.Model(&models.AuditEvent{}).Where("event_type = ?", auditChainVerificationFailedEvent).Count(&n).Error)
	assert.Equal(t, int64(1), n, "one failure event, not one per start")
}

// Same height, another head: the database certifies as many events as the
// witness, but the witness's head row now carries another hash.
func TestAuditWitnessAtStart_SameHeightOtherHeadIsRecorded(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	witness := plantWitness(t, h.w, func(cp *models.AuditCheckpoint, _ *auditSealBinding) { cp.HeadHash = strings.Repeat("ab", 32) })
	h.restart(t)
	why, err := h.c.CheckAuditWitnessAtStart(context.Background())
	require.NoError(t, err)
	assert.Contains(t, why, "now has a different hash")
	assertWitnessRefusalRecorded(t, h, witness)
}

// A witness written after more accepted losses than the database holds is a
// database from before an acceptance (or an altered witness): recorded.
func TestAuditWitnessAtStart_MoreSealsInWitnessIsRecorded(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	witness := plantWitness(t, h.w, func(_ *models.AuditCheckpoint, b *auditSealBinding) { b.N, b.Digest = 2, "later-seal-list" })
	h.restart(t)
	why, err := h.c.CheckAuditWitnessAtStart(context.Background())
	require.NoError(t, err)
	assert.Contains(t, why, "accepted audit loss")
	assertWitnessRefusalRecorded(t, h, witness)
}

// Every state in which the checkpoint write mirrors (or replaces) the
// witness without a refusal is also silent at start.
func TestAuditWitnessAtStart_NothingToReport(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]func(t *testing.T, h *witnessHost){
		// A new install, and any deployment before its first checkpoint.
		"no witness file": func(t *testing.T, h *witnessHost) { require.NoError(t, os.Remove(h.w)) },
		// The checkpoint write replaces it; the start logs and compares nothing.
		"witness does not parse": func(t *testing.T, h *witnessHost) {
			require.NoError(t, os.WriteFile(h.w, []byte("not a mark"), 0o600))
		},
		"witness is a directory": func(t *testing.T, h *witnessHost) {
			require.NoError(t, os.Remove(h.w))
			require.NoError(t, os.Mkdir(h.w, 0o700))
		},
		"witness cannot be read": func(t *testing.T, h *witnessHost) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a mode-0 file")
			}
			require.NoError(t, os.Chmod(h.w, 0))
		},
		"database equal to the witness": func(t *testing.T, h *witnessHost) {},
		// The witness lags behind: a witness write was lost after its commit.
		"database ahead of the witness": func(t *testing.T, h *witnessHost) {
			old := readWitnessFile(t, h.w)
			require.NoError(t, h.tick(t, "secret.read", 3))
			require.NoError(t, writeFileAtomic0600(h.w, []byte(old)))
		},
		// `admin restore --allow-rollback` resets the witness to the restored
		// database (restore_commit.go ReplaceWitness).
		"sanctioned rollback reset the witness": func(t *testing.T, h *witnessHost) {
			copyPath := h.snapshot(t)
			require.NoError(t, h.tick(t, "secret.read", 3))
			h.close(t)
			require.NoError(t, os.Rename(copyPath, h.dbPath))
			h.open(t, true)
			mark, ok, err := h.c.storage.GetSystemMetadata(context.Background(), auditHighWaterKey)
			require.NoError(t, err)
			require.True(t, ok)
			require.NoError(t, writeFileAtomic0600(h.w, []byte(mark)))
		},
		// Signed under the key before a key change: signatures are not
		// compared, only what the witness certifies.
		"witness under the previous key": func(t *testing.T, h *witnessHost) {
			plantWitness(t, h.w, func(cp *models.AuditCheckpoint, _ *auditSealBinding) { cp.KeyVersion = "v0" })
		},
		// The deployment id is not compared here (as at the checkpoint write);
		// `admin verify-audit` with the key reports a witness of another
		// deployment.
		"witness bound to another deployment": func(t *testing.T, h *witnessHost) {
			plantWitness(t, h.w, func(_ *models.AuditCheckpoint, b *auditSealBinding) { b.DeploymentID = "another-deployment" })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newWitnessHost(t)
			launderCertify(t, h.c, h.clk)
			tc(t, h)
			h.restart(t)
			assertStartFindsNothing(t, h.c, h.w)
		})
	}
}

// No witness path (PostgreSQL, or a core with no database file) and no
// checkpoint key: nothing is compared, even over a rolled-back database.
func TestAuditWitnessAtStart_NoPathOrNoKeyComparesNothing(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, _ := certifyAndCopy(t, h)
	h.rollBack(t, copyPath, true)
	noPath := restartCore(t, store.NewLocalStorage(h.db), h.clk, true)
	assertStartFindsNothing(t, noPath, h.w)
	noKey := withWitness(NewKeyorixCore(store.NewLocalStorage(h.db)), h.w)
	assertStartFindsNothing(t, noKey, h.w)
}

// After an accepted loss the database holds fewer events under more seals:
// a witness from before the acceptance is not ahead of it, and one the
// acceptance mirrored is equal.
func TestAuditWitnessAtStart_AcceptedLossIsNotBehind(t *testing.T) {
	for _, mirrored := range []bool{false, true} {
		t.Run(map[bool]string{false: "witness from before", true: "witness mirrored"}[mirrored], func(t *testing.T) {
			fcRun(t, func(t *testing.T, e *fcEnv) {
				w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
				withWitness(e.c, w)
				fcCertify(t, e)
				before := readWitnessFile(t, w)
				c := e.restart()
				if mirrored {
					withWitness(c, w)
				}
				sealAccept(t, c, sealReq(sealDeleteRow(t, e, c, 3)))
				c = withWitness(e.restart(), w)
				if !mirrored {
					require.Equal(t, before, readWitnessFile(t, w), "precondition: the witness predates the acceptance")
				}
				assertStartFindsNothing(t, c, w)
			})
		})
	}
}

// A database error reading the checkpoint is returned; nothing is recorded
// and the witness stays.
func TestAuditWitnessAtStart_DatabaseErrorIsReturned(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	witness := readWitnessFile(t, h.w)
	h.close(t)
	why, err := h.c.CheckAuditWitnessAtStart(context.Background())
	require.Error(t, err)
	assert.Empty(t, why)
	assert.Equal(t, witness, readWitnessFile(t, h.w))
}

// The start comparison costs a few reads by key, never a walk of the chain:
// every audit_events statement reads the witness's head row by its id.
func TestAuditWitnessAtStart_ReadsByKeyOnly(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	for range 3 {
		require.NoError(t, h.tick(t, "secret.read", 50))
	}
	h.restart(t)
	rec := &sqlRecorder{}
	h.db.Logger = rec
	why, err := h.c.CheckAuditWitnessAtStart(context.Background())
	h.db.Logger = logger.Discard
	require.NoError(t, err)
	require.Empty(t, why)
	var events []string
	for _, s := range rec.stmts {
		if strings.Contains(s, "audit_events") {
			events = append(events, s)
		}
	}
	assert.LessOrEqual(t, len(rec.stmts), 12, "a few statements: %q", rec.stmts)
	require.NotEmpty(t, events, "the witness's head row is read")
	for _, s := range events {
		assert.Regexp(t, `(?i)where id = \d+`, s, "an audit_events read by id")
		assert.NotContains(t, strings.ToLower(s), "order by", "a read by id, not a scan")
	}
}
