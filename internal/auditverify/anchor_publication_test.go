package auditverify_test

// ADR-127 §5.1 and Amendment 1 (A1.2, A1.5): the server publishes every
// checkpoint it writes as an export-checkpoint file in
// audit.anchor_publication.dir, after the commit, never failing the
// checkpoint or an audit write when the directory cannot be written.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/protectedmetrics"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// anchorPublicationFailures reads keyorix_audit_anchor_publication_failures_total.
func anchorPublicationFailures(t *testing.T) float64 {
	t.Helper()
	mfs, err := protectedmetrics.Registry.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() == "keyorix_audit_anchor_publication_failures_total" {
			return mf.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatal("keyorix_audit_anchor_publication_failures_total is not registered")
	return 0
}

// anchorFileNames lists the *.json entries of dir, sorted.
func anchorFileNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, ent := range ents {
		if strings.HasSuffix(ent.Name(), ".json") {
			out = append(out, ent.Name())
		}
	}
	slices.Sort(out)
	return out
}

// requirePublished asserts dir holds the anchor of b, byte for byte what
// `admin audit export-checkpoint` writes for it, mode 0600.
func requirePublished(t *testing.T, dir string, b *auditverify.ExternalAnchorBundle) {
	t.Helper()
	name, err := auditverify.AnchorFileName(b)
	require.NoError(t, err)
	path := filepath.Join(dir, name)
	got, err := os.ReadFile(path)
	require.NoError(t, err, "checkpoint %d/%d has no anchor file", b.ChainedEvents, b.HeadID)
	want, err := auditverify.MarshalAnchorBundle(b)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got))
	fi, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

// The anchor is published for the committed checkpoint and is the
// export-checkpoint of that row; a checkpoint that does not commit (refused
// over a broken chain) publishes nothing.
func TestAnchorPublish_AfterCommitOnly(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditIncrementalVerification(time.Minute, 4)
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.log(10, time.Hour)
		_, wrote, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		require.Len(t, anchorFileNames(t, dir), 1)
		stored := e.anchorBundle()
		requirePublished(t, dir, stored)

		published, err := auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		require.Equal(t, auditverify.VerdictValid, e.verify(fixedCheckpointKey, published.Files[0].Bundle).Verdict,
			"the published anchor verifies the trail it was written for")

		e.log(5, 0)
		e.exec("UPDATE audit_events SET description = 'tampered' WHERE id = (SELECT MAX(id) FROM audit_events)")
		_, wrote, err = e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.Error(t, err, "test bug: a checkpoint over a broken chain must be refused")
		require.False(t, wrote)
		require.Len(t, anchorFileNames(t, dir), 1, "a checkpoint that did not commit was published")
	})
}

// A directory that cannot be written (here: gone, as an unmounted volume)
// never fails the checkpoint and never refuses a later audit write; audit
// verify reports not_proven, the counter counts it, and the next successful
// publication clears it (ADR-127 A1.2).
func TestAnchorPublish_FailureNeverFailsCheckpoint(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := filepath.Join(t.TempDir(), "anchors")
		require.NoError(t, os.Mkdir(dir, 0o700))
		e.core.SetAuditIncrementalVerification(time.Minute, 4)
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.log(10, time.Hour)
		_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.NoError(t, os.RemoveAll(dir))

		failures := anchorPublicationFailures(t)
		e.log(5, 0)
		cp, wrote, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err, "a publication failure failed the checkpoint")
		require.True(t, wrote)
		require.Equal(t, e.count("SELECT COUNT(*) FROM audit_events"), cp.ChainedEvents)
		require.Equal(t, cp.ChainedEvents, e.anchorBundle().ChainedEvents, "the checkpoint is stored")
		require.Greater(t, anchorPublicationFailures(t), failures, "the failure is counted")

		before := e.count("SELECT COUNT(*) FROM audit_events")
		e.core.LogRoleCreated(e.ctx, 0, 1, "after-anchor-failure")
		require.Equal(t, before+1, e.count("SELECT COUNT(*) FROM audit_events"), "an audit write was refused after a publication failure")

		r, err := e.core.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "the newest checkpoint was not published since")

		require.NoError(t, os.Mkdir(dir, 0o700))
		_, wrote, err = e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		requirePublished(t, dir, e.anchorBundle())
		r, err = e.core.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.NotContains(t, r.NotProvenReason, "not published", "a successful publication clears the failure")
	})
}

// Two servers on one PostgreSQL database, each with its own connection pool,
// take turns writing checkpoints into one shared directory: every checkpoint
// gets its own file, none is overwritten, and a second publication of the
// same checkpoint (another replica's catch-up) is identical-bytes success.
func TestAnchorPublish_TwoCoresOnePGDatabase_DistinctFiles(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t) // skips without KEYORIX_TEST_PG_DSN
	db2, err := gorm.Open(postgres.Open(f.dsn), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { closeGorm(db2) })
	dir := t.TempDir()
	cores := []*core.KeyorixCore{f.core, core.NewKeyorixCore(store.NewLocalStorage(db2))}
	cores[1].SetAuditCheckpointKey(fixedCheckpointKey, "v1")
	for _, c := range cores {
		c.SetAuditIncrementalVerification(time.Minute, 4)
		c.SetAuditAnchorPublisher(auditanchor.New(dir))
	}
	e := &truncEnv{t: t, ctx: f.ctx, backend: "postgres", db: f.db, local: f.local, core: f.core, open: f.openIndependent, log: f.logEvents}

	var stored []*auditverify.ExternalAnchorBundle
	for i := range 4 {
		e.log(3, 0)
		_, wrote, err := cores[i%2].WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		stored = append(stored, e.anchorBundle())
	}
	require.Len(t, anchorFileNames(t, dir), len(stored))
	for _, b := range stored {
		requirePublished(t, dir, b)
	}

	_, published, err := cores[1].PublishAuditAnchorCatchUp(e.ctx)
	require.NoError(t, err)
	require.False(t, published, "the newest checkpoint already has its file")
	requirePublished(t, dir, stored[len(stored)-1])
	require.Len(t, anchorFileNames(t, dir), len(stored))
}

// A trail written before publication was turned on: the first start with the
// directory publishes the newest stored checkpoint, a second start publishes
// nothing and leaves the file as it was (ADR-127 A1.2 catch-up).
func TestAnchorPublish_StartCatchUp_Idempotent(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.rollbackChain() // two checkpoints, no publisher
		dir := t.TempDir()
		stored := e.anchorBundle()

		first := e.restartedCore()
		first.SetAuditAnchorPublisher(auditanchor.New(dir))
		cp, published, err := first.PublishAuditAnchorCatchUp(e.ctx)
		require.NoError(t, err)
		require.NotNil(t, cp)
		require.True(t, published)
		require.Len(t, anchorFileNames(t, dir), 1)
		requirePublished(t, dir, stored)
		name, err := auditverify.AnchorFileName(stored)
		require.NoError(t, err)
		fi1, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)

		second := e.restartedCore()
		second.SetAuditAnchorPublisher(auditanchor.New(dir))
		_, published, err = second.PublishAuditAnchorCatchUp(e.ctx)
		require.NoError(t, err)
		require.False(t, published, "a second start published again")
		require.Len(t, anchorFileNames(t, dir), 1)
		fi2, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Equal(t, fi1.ModTime(), fi2.ModTime(), "the anchor file was rewritten")
		requirePublished(t, dir, stored)
	})
}

// PublishAnchorFile never overwrites: identical bytes are success, other
// bytes are an error that leaves the file, and a missing directory is not
// created.
func TestPublishAnchorFile_ExclusiveIdenticalBytesOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	b := &auditverify.ExternalAnchorBundle{ChainedEvents: 7, HeadID: 7, HeadHash: strings.Repeat("a", 64), KeyVersion: "v1", Signature: strings.Repeat("0f", 32)}
	path, err := auditverify.PublishAnchorFile(dir, b)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "anchor-7-7-0f0f0f0f0f0f.json"), path)
	_, err = auditverify.PublishAnchorFile(dir, b)
	require.NoError(t, err, "identical bytes are success")

	require.NoError(t, os.WriteFile(path, []byte(`{"other":true}`), 0o600))
	_, err = auditverify.PublishAnchorFile(dir, b)
	require.ErrorContains(t, err, "other content")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.JSONEq(t, `{"other":true}`, string(got), "a differing file was overwritten")
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, ents, 1, "a temporary file was left behind")

	missing := filepath.Join(dir, "missing")
	_, err = auditverify.PublishAnchorFile(missing, b)
	require.Error(t, err)
	_, err = os.Stat(missing)
	require.ErrorIs(t, err, os.ErrNotExist, "the directory was created")
}
