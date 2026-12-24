// audit_chain_hash_version_test.go — AUDIT-HASH-V3-1: the hash version registry
// (ADR-029 amendment "hash version 3") on the store side. The golden vectors
// below are repeated in internal/auditverify/hash_version_test.go, so the two
// implementations are pinned to the same bytes.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Golden v3 entry hashes of goldenV3Event with prev_hash "abc" and
// machine_identity_id NULL, 0 and 7, and its v2 hash.
const (
	goldenV3MachineNull = "49ba783a72021e076bcbf3724f0789512138084a9795814bb806c3c7954a7b26"
	goldenV3Machine0    = "a3c4c61c08c7dc91d0f2fa101cc915b660bb39b96af1123ece14c9dacf12735b"
	goldenV3Machine7    = "7534fee8ed66318797a344fb097bff124c2d526d46a4fb73f5e6ed0c6792c8ac"
	goldenV2            = "1c14e166e6ea3007359a6dc1e68d687d5afcac7477f2bae101d40411a6d7fad5"
)

func goldenV3Event(version *int16, machine *uint) *models.AuditEvent {
	u, p, tr := uint(7), uint(3), true
	return &models.AuditEvent{EventType: "secret.read", UserID: &u, ProjectID: &p, IPAddress: "10.0.0.1",
		Description: "golden", Success: &tr, EventTime: time.Unix(1700000000, 123456000).UTC(),
		ActorType: "machine", MachineIdentityID: machine, HashVersion: version}
}

// v3Preimage spells the ADR's v3 input out field by field, independently of
// auditEntryHashParts.
func v3Preimage(prev string, machine *uint) []byte {
	var b []byte
	field := func(s []byte) {
		b = binary.BigEndian.AppendUint64(b, uint64(len(s)))
		b = append(b, s...)
	}
	field([]byte("keyorix-audit-v3"))
	field([]byte(prev))
	for _, f := range []string{"secret.read", "7", "", "3", "10.0.0.1", "golden", "true", "1700000000123456", "", "", "", "false", "machine"} {
		field([]byte(f))
	}
	m := make([]byte, 9)
	if machine != nil {
		m[0] = 1
		binary.BigEndian.PutUint64(m[1:], uint64(*machine))
	}
	field(m)
	return b
}

func TestAuditHashV3_GoldenVectors(t *testing.T) {
	v3 := auditHashVersionV3
	zero, seven := uint(0), uint(7)
	for _, tc := range []struct {
		name    string
		machine *uint
		want    string
	}{{"machine NULL", nil, goldenV3MachineNull}, {"machine 0", &zero, goldenV3Machine0}, {"machine 7", &seven, goldenV3Machine7}} {
		sum := sha256.Sum256(v3Preimage("abc", tc.machine))
		assert.Equal(t, hex.EncodeToString(sum[:]), computeAuditEntryHash(goldenV3Event(&v3, tc.machine), "abc"), "%s: the encoder differs from the ADR's byte layout", tc.name)
		assert.Equal(t, tc.want, computeAuditEntryHash(goldenV3Event(&v3, tc.machine), "abc"), tc.name)
	}
	// NULL and 0 are different inputs: presence is hashed.
	assert.NotEqual(t, goldenV3MachineNull, goldenV3Machine0)
	// A NULL version is the v2 encoding, which does not hash the machine id.
	assert.Equal(t, goldenV2, computeAuditEntryHash(goldenV3Event(nil, &seven), "abc"))
	assert.Equal(t, goldenV2, computeAuditEntryHash(goldenV3Event(nil, nil), "abc"))
	// A version outside the registry has no encoding.
	for _, v := range []int16{1, 2, 4, 5, 6, 0, -1} {
		assert.Empty(t, computeAuditEntryHash(goldenV3Event(&v, nil), "abc"), "version %d", v)
	}
}

// Every append writes version 3, whatever the caller set.
func TestAuditHashV3_AppendStampsVersion(t *testing.T) {
	for name, newStore := range hvStores {
		t.Run(name, func(t *testing.T) {
			ls := newStore(t)
			for _, v := range []*int16{nil, ptrInt16(1), ptrInt16(4)} {
				e := &models.AuditEvent{EventType: "secret.read", EventTime: time.Now().UTC(), ActorType: "user", HashVersion: v}
				require.NoError(t, ls.LogAuditEvent(context.Background(), e))
			}
			for _, e := range hvRows(t, ls) {
				require.NotNil(t, e.HashVersion, "row %d", e.ID)
				assert.Equal(t, auditHashVersionV3, *e.HashVersion, "row %d", e.ID)
				assert.Equal(t, computeAuditEntryHash(e, e.PrevHash), e.EntryHash, "row %d", e.ID)
			}
			v, err := ls.VerifyAuditChain(context.Background(), nil)
			require.NoError(t, err)
			assert.True(t, v.Valid, v.Reason)
		})
	}
}

var hvStores = map[string]func(*testing.T) *LocalStorage{"SQLite": multiRowSQLiteStore, "Postgres": multiRowPGStore}

func ptrInt16(v int16) *int16 { return &v }

func hvRows(t *testing.T, ls *LocalStorage) []*models.AuditEvent {
	t.Helper()
	var rows []*models.AuditEvent
	require.NoError(t, ls.db.Order("id").Find(&rows).Error)
	return rows
}

// hvRow is how hvRechain rewrites one row: its version, and whether it is an
// unchained (pre-ADR-029) row.
type hvRow struct {
	version   *int16
	unchained bool
}

// hvRechain rewrites every row's version and re-links the whole chain under
// the versions given, as a server of that era would have written it.
func hvRechain(t *testing.T, ls *LocalStorage, spec []hvRow) {
	t.Helper()
	rows := hvRows(t, ls)
	require.Len(t, rows, len(spec))
	prev := auditGenesisHash
	for i, e := range rows {
		e.HashVersion = spec[i].version
		entry, prevCol := "", ""
		if !spec[i].unchained {
			prevCol, entry = prev, computeAuditEntryHash(e, prev)
			prev = entry
		}
		require.NoError(t, ls.db.Model(&models.AuditEvent{}).Where("id = ?", e.ID).
			Updates(map[string]any{"prev_hash": prevCol, "entry_hash": entry, "hash_version": spec[i].version}).Error)
	}
}

func hvSpec(versions ...*int16) []hvRow {
	out := make([]hvRow, len(versions))
	for i, v := range versions {
		out[i] = hvRow{version: v}
	}
	return out
}

// TestAuditHashV3_CaseMatrix: each case shapes a six-row chain and states the
// verdict and the first broken row; VerifyAuditChain must agree on both
// dialects. internal/auditverify runs the same matrix against its own walk.
func TestAuditHashV3_CaseMatrix(t *testing.T) {
	v3 := ptrInt16(auditHashVersionV3)
	for _, tc := range []struct {
		name   string
		shape  func(t *testing.T, ls *LocalStorage)
		broken uint // 0: VALID
	}{
		{"all v3 as appended", func(*testing.T, *LocalStorage) {}, 0},
		{"mixed v2 then v3", func(t *testing.T, ls *LocalStorage) { hvRechain(t, ls, hvSpec(nil, nil, nil, v3, v3, v3)) }, 0},
		{"v3 then NULL", func(t *testing.T, ls *LocalStorage) { hvRechain(t, ls, hvSpec(nil, v3, nil, v3, v3, v3)) }, 3},
		{"v3 last row's version removed", func(t *testing.T, ls *LocalStorage) {
			hvExec(t, ls, "UPDATE audit_events SET hash_version = NULL WHERE id = 6")
		}, 6},
		{"every row's version removed", func(t *testing.T, ls *LocalStorage) { hvExec(t, ls, "UPDATE audit_events SET hash_version = NULL") }, 1},
		{"v3 machine id set", func(t *testing.T, ls *LocalStorage) {
			hvExec(t, ls, "UPDATE audit_events SET machine_identity_id = 42 WHERE id = 3")
		}, 3},
		{"v3 machine id 0 nulled", func(t *testing.T, ls *LocalStorage) {
			hvExec(t, ls, "UPDATE audit_events SET machine_identity_id = 0 WHERE id = 3")
			hvRechain(t, ls, hvSpec(v3, v3, v3, v3, v3, v3))
			hvExec(t, ls, "UPDATE audit_events SET machine_identity_id = NULL WHERE id = 3")
		}, 3},
		{"v2 machine id set (outside the v2 chain)", func(t *testing.T, ls *LocalStorage) {
			hvRechain(t, ls, hvSpec(nil, nil, nil, nil, nil, nil))
			hvExec(t, ls, "UPDATE audit_events SET machine_identity_id = 42 WHERE id = 3")
		}, 0},
		{"unchained legacy prefix", func(t *testing.T, ls *LocalStorage) {
			hvRechain(t, ls, append([]hvRow{{unchained: true}}, hvSpec(nil, v3, v3, v3, v3)...))
		}, 0},
		{"version on an unchained row", func(t *testing.T, ls *LocalStorage) {
			hvRechain(t, ls, append([]hvRow{{version: v3, unchained: true}}, hvSpec(nil, v3, v3, v3, v3)...))
		}, 1},
	} {
		for name, newStore := range hvStores {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				ls := newStore(t)
				hvAppend(t, ls, 6)
				tc.shape(t, ls)
				hvAssertVerdict(t, ls, tc.broken)
			})
		}
	}
	for _, v := range []int16{1, 2, 4, 5, 6, 0, -1} {
		for name, newStore := range hvStores {
			t.Run(fmt.Sprintf("unknown version %d/%s", v, name), func(t *testing.T) {
				// After NULL rows only, so the registry, not the monotonic rule, refuses it.
				ls := newStore(t)
				hvAppend(t, ls, 6)
				hvRechain(t, ls, hvSpec(nil, nil, nil, nil, nil, nil))
				hvExec(t, ls, "UPDATE audit_events SET hash_version = ? WHERE id = 4", v)
				hvAssertVerdict(t, ls, 4)
			})
		}
	}
}

func hvAppend(t *testing.T, ls *LocalStorage, n int) {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Second)
	for i := range n {
		appendEvent(t, ls, "secret.read", "row", base.Add(time.Duration(i)*time.Second))
	}
}

func hvExec(t *testing.T, ls *LocalStorage, q string, args ...any) {
	t.Helper()
	require.NoError(t, ls.db.Exec(q, args...).Error)
}

func hvAssertVerdict(t *testing.T, ls *LocalStorage, broken uint) {
	t.Helper()
	v, err := ls.VerifyAuditChain(context.Background(), nil)
	require.NoError(t, err)
	if broken == 0 {
		assert.True(t, v.Valid, v.Reason)
		return
	}
	require.False(t, v.Valid, "must be BROKEN at row %d", broken)
	require.NotNil(t, v.FirstBrokenID)
	assert.Equal(t, broken, *v.FirstBrokenID, v.Reason)
}

// A segment walk seeded from a v3 row knows versioned rows have begun.
func TestAuditHashV3_SegmentSeededFromV3RowRefusesNull(t *testing.T) {
	for name, newStore := range hvStores {
		t.Run(name, func(t *testing.T) {
			ls := newStore(t)
			hvAppend(t, ls, 4)
			v3 := ptrInt16(auditHashVersionV3)
			hvRechain(t, ls, hvSpec(v3, v3, nil, nil))
			rows := hvRows(t, ls)
			v, err := ls.VerifyAuditChainSegment(context.Background(), storage.AuditChainSegment{AfterID: rows[1].ID, SeedHash: rows[1].EntryHash})
			require.NoError(t, err)
			require.False(t, v.Valid)
			require.NotNil(t, v.FirstBrokenID)
			assert.Equal(t, rows[2].ID, *v.FirstBrokenID, v.Reason)

			// The seed row itself must carry a known version.
			hvExec(t, ls, "UPDATE audit_events SET hash_version = 5 WHERE id = ?", rows[1].ID)
			v, err = ls.VerifyAuditChainSegment(context.Background(), storage.AuditChainSegment{AfterID: rows[1].ID, SeedHash: rows[1].EntryHash})
			require.NoError(t, err)
			require.False(t, v.Valid)
			assert.Equal(t, rows[1].ID, *v.FirstBrokenID, v.Reason)
		})
	}
}

// The encoding migration refuses a chain the registry breaks, instead of
// re-hashing it into one that verifies.
func TestAuditHashV3_MigrateRefusesRegistryBreak(t *testing.T) {
	v3 := ptrInt16(auditHashVersionV3)
	for name, shape := range map[string]func(*testing.T, *LocalStorage){
		"v3 then NULL": func(t *testing.T, ls *LocalStorage) { hvRechain(t, ls, hvSpec(v3, nil, v3)) },
		"unknown version": func(t *testing.T, ls *LocalStorage) {
			hvRechain(t, ls, hvSpec(nil, nil, nil))
			hvExec(t, ls, "UPDATE audit_events SET hash_version = 5 WHERE id = 2")
		},
		"version on an unchained row": func(t *testing.T, ls *LocalStorage) {
			hvRechain(t, ls, []hvRow{{version: v3, unchained: true}, {}, {}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			ls := newAuditChainTestStore(t)
			hvAppend(t, ls, 3)
			shape(t, ls)
			before := hvRows(t, ls)
			_, err := ls.MigrateAuditChainEncoding(context.Background(), false, nil)
			require.Error(t, err)
			assert.True(t, errors.Is(err, storage.ErrAuditChainReencodeRefused), "%v", err)
			assert.Equal(t, before, hvRows(t, ls), "a refused migration changes nothing")
		})
	}
}
