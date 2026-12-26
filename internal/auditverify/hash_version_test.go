// hash_version_test.go — AUDIT-HASH-V3-1: the independent hash version
// registry (hash_version.go) agrees byte for byte with the store's
// (internal/storage/store/audit_chain_hash_version_test.go holds the same
// golden vectors) and verdict for verdict with the server's own walk, on
// SQLite and Postgres, including databases whose schema predates the column.
package auditverify_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func goldenRow(version *int64, machine *uint64) *auditverify.AuditEventRow {
	u, p, tr := uint64(7), uint64(3), true
	return &auditverify.AuditEventRow{EventType: "secret.read", UserID: &u, ProjectID: &p, IPAddress: "10.0.0.1",
		Description: "golden", Success: &tr, EventTime: time.Unix(1700000000, 123456000).UTC(),
		ActorType: "machine", MachineIdentityID: machine, HashVersion: version}
}

// The same vectors as the store's TestAuditHashV3_GoldenVectors.
func TestHashVersion_GoldenVectorsMatchStore(t *testing.T) {
	v3 := int64(auditverify.HashVersionV3)
	zero, seven := uint64(0), uint64(7)
	assert.Equal(t, "49ba783a72021e076bcbf3724f0789512138084a9795814bb806c3c7954a7b26", auditverify.ComputeEntryHash(goldenRow(&v3, nil), "abc"))
	assert.Equal(t, "a3c4c61c08c7dc91d0f2fa101cc915b660bb39b96af1123ece14c9dacf12735b", auditverify.ComputeEntryHash(goldenRow(&v3, &zero), "abc"))
	assert.Equal(t, "7534fee8ed66318797a344fb097bff124c2d526d46a4fb73f5e6ed0c6792c8ac", auditverify.ComputeEntryHash(goldenRow(&v3, &seven), "abc"))
	assert.Equal(t, "1c14e166e6ea3007359a6dc1e68d687d5afcac7477f2bae101d40411a6d7fad5", auditverify.ComputeEntryHash(goldenRow(nil, &seven), "abc"))
	for _, v := range []int64{1, 2, 4, 5, 6, 0, -1, 1 << 40} {
		assert.Empty(t, auditverify.ComputeEntryHash(goldenRow(&v, nil), "abc"), "version %d", v)
	}
}

// hvEnv is a backend-neutral view of diffFixture / pgFixture.
type hvEnv struct {
	t    *testing.T
	db   *gorm.DB
	core *core.KeyorixCore
	open func() *auditverify.DB
	log  func(n int)
}

func hvEnvs(t *testing.T) map[string]func(*testing.T) *hvEnv {
	return map[string]func(*testing.T) *hvEnv{
		"SQLite": func(t *testing.T) *hvEnv {
			f := newDiffFixture(t)
			return &hvEnv{t: t, db: f.db, core: f.core, open: f.openIndependent, log: func(n int) { f.logEvents(n, time.Hour) }}
		},
		"Postgres": func(t *testing.T) *hvEnv {
			f := newPGFixture(t)
			return &hvEnv{t: t, db: f.db, core: f.core, open: f.openIndependent, log: func(n int) { f.logEvents(n, time.Hour) }}
		},
	}
}

func (e *hvEnv) exec(q string, args ...any) {
	e.t.Helper()
	require.NoError(e.t, e.db.Exec(q, args...).Error)
}

func u64(p *uint) *uint64 {
	if p == nil {
		return nil
	}
	v := uint64(*p)
	return &v
}

// rechain rewrites every row's version (nil entries of unchained mark an
// unchained row) and re-links the chain with this package's own encoder, so
// the server's walk checks hashes it did not compute.
func (e *hvEnv) rechain(versions []*int64, unchained ...int) {
	e.t.Helper()
	var rows []models.AuditEvent
	require.NoError(e.t, e.db.Order("id").Find(&rows).Error)
	require.Len(e.t, rows, len(versions))
	skip := map[int]bool{}
	for _, i := range unchained {
		skip[i] = true
	}
	prev := auditverify.GenesisHash
	for i, m := range rows {
		r := &auditverify.AuditEventRow{ID: uint64(m.ID), EventType: m.EventType, UserID: u64(m.UserID), SecretNodeID: u64(m.SecretNodeID),
			ProjectID: u64(m.ProjectID), IPAddress: m.IPAddress, Description: m.Description, Success: m.Success, EventTime: m.EventTime,
			Diff: m.Diff, ImpersonatedBy: u64(m.ImpersonatedBy), ActingAs: u64(m.ActingAs), Impersonation: m.Impersonation,
			ActorType: m.ActorType, MachineIdentityID: u64(m.MachineIdentityID), HashVersion: versions[i]}
		prevCol, entry := "", ""
		if !skip[i] {
			prevCol, entry = prev, auditverify.ComputeEntryHash(r, prev)
			prev = entry
		}
		e.exec("UPDATE audit_events SET prev_hash = ?, entry_hash = ?, hash_version = ? WHERE id = ?", prevCol, entry, versions[i], m.ID)
	}
}

// assertAgree runs both verifiers and requires the same verdict and first
// broken row, which must be broken (0: VALID).
func (e *hvEnv) assertAgree(broken uint64) {
	e.t.Helper()
	ctx := context.Background()
	want, err := e.core.VerifyAuditChain(ctx)
	require.NoError(e.t, err)
	got, err := auditverify.Verify(ctx, e.open(), auditverify.Options{})
	require.NoError(e.t, err)
	if broken == 0 {
		assert.True(e.t, want.Valid, "server: %s", want.Reason)
		assert.Equal(e.t, auditverify.VerdictValid, got.Verdict, "auditverify: %s", got.Reason)
		return
	}
	require.False(e.t, want.Valid, "server must read BROKEN at %d", broken)
	require.NotNil(e.t, want.FirstBrokenID)
	assert.Equal(e.t, uint(broken), *want.FirstBrokenID, "server: %s", want.Reason)
	require.Equal(e.t, auditverify.VerdictBroken, got.Verdict, "auditverify: %s", got.Reason)
	require.NotNil(e.t, got.FirstBrokenID)
	assert.Equal(e.t, broken, *got.FirstBrokenID, "auditverify: %s", got.Reason)
}

func ver(v int64) *int64 { return &v }

// TestHashVersion_DifferentialMatrix is the store's TestAuditHashV3_CaseMatrix
// run through both verifiers on both backends.
func TestHashVersion_DifferentialMatrix(t *testing.T) {
	v3 := ver(auditverify.HashVersionV3)
	cases := []struct {
		name   string
		shape  func(e *hvEnv)
		broken uint64
	}{
		{"all v3 as appended", func(*hvEnv) {}, 0},
		{"mixed v2 then v3", func(e *hvEnv) { e.rechain([]*int64{nil, nil, nil, v3, v3, v3}) }, 0},
		{"v3 then NULL", func(e *hvEnv) { e.rechain([]*int64{nil, v3, nil, v3, v3, v3}) }, 3},
		{"v3 last row's version removed", func(e *hvEnv) { e.exec("UPDATE audit_events SET hash_version = NULL WHERE id = 6") }, 6},
		{"every row's version removed", func(e *hvEnv) { e.exec("UPDATE audit_events SET hash_version = NULL") }, 1},
		{"v3 machine id set", func(e *hvEnv) { e.exec("UPDATE audit_events SET machine_identity_id = 42 WHERE id = 3") }, 3},
		{"v3 machine id 0 nulled", func(e *hvEnv) {
			e.exec("UPDATE audit_events SET machine_identity_id = 0 WHERE id = 3")
			e.rechain([]*int64{v3, v3, v3, v3, v3, v3})
			e.exec("UPDATE audit_events SET machine_identity_id = NULL WHERE id = 3")
		}, 3},
		{"v2 machine id set (outside the v2 chain)", func(e *hvEnv) {
			e.rechain(make([]*int64, 6))
			e.exec("UPDATE audit_events SET machine_identity_id = 42 WHERE id = 3")
		}, 0},
		{"unchained legacy prefix", func(e *hvEnv) { e.rechain([]*int64{nil, nil, v3, v3, v3, v3}, 0) }, 0},
		{"version on an unchained row", func(e *hvEnv) { e.rechain([]*int64{v3, nil, v3, v3, v3, v3}, 0) }, 1},
	}
	for _, v := range []int64{1, 2, 4, 5, 6, 0, -1} {
		cases = append(cases, struct {
			name   string
			shape  func(e *hvEnv)
			broken uint64
		}{fmt.Sprintf("unknown version %d", v), func(e *hvEnv) {
			e.rechain(make([]*int64, 6))
			e.exec("UPDATE audit_events SET hash_version = ? WHERE id = 4", v)
		}, 4})
	}
	for _, tc := range cases {
		for name, newEnv := range hvEnvs(t) {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				e := newEnv(t)
				e.log(6)
				tc.shape(e)
				e.assertAgree(tc.broken)
			})
		}
	}
}

// TestHashVersion_ArchiveWithoutTheColumns: a database or archive written
// before machine_identity_id and hash_version existed verifies, every row as
// a legacy row, and tampering in it is still found. Dropping the column from a
// database holding v3 rows hides nothing: they then read BROKEN.
func TestHashVersion_ArchiveWithoutTheColumns(t *testing.T) {
	for name, newEnv := range hvEnvs(t) {
		t.Run(name, func(t *testing.T) {
			old := newEnv(t)
			old.log(5)
			old.rechain(make([]*int64, 5))
			old.exec("ALTER TABLE audit_events DROP COLUMN hash_version")
			old.exec("ALTER TABLE audit_events DROP COLUMN machine_identity_id")
			got, err := auditverify.Verify(context.Background(), old.open(), auditverify.Options{})
			require.NoError(t, err)
			assert.Equal(t, auditverify.VerdictValid, got.Verdict, got.Reason)
			assert.Equal(t, int64(5), got.ChainedEvents)

			old.exec("UPDATE audit_events SET description = 'edited' WHERE id = 2")
			got, err = auditverify.Verify(context.Background(), old.open(), auditverify.Options{})
			require.NoError(t, err)
			require.Equal(t, auditverify.VerdictBroken, got.Verdict, got.Reason)
			assert.Equal(t, uint64(2), *got.FirstBrokenID)

			dropped := newEnv(t)
			dropped.log(3)
			dropped.exec("ALTER TABLE audit_events DROP COLUMN hash_version")
			got, err = auditverify.Verify(context.Background(), dropped.open(), auditverify.Options{})
			require.NoError(t, err)
			require.Equal(t, auditverify.VerdictBroken, got.Verdict, got.Reason)
			assert.Equal(t, uint64(1), *got.FirstBrokenID)
		})
	}
}
