// authz_walk_digest_cache_test.go -- awTakeDigest without re-reading an unchanged database.
//
// The authorization walks (dead credentials, write routes) digest every table before and
// after each route call: 75 SELECTs each, 3,872 digests in one dead-credential group, 94% of
// its run time, while the database changed in 13 of 1,936 calls (a refused request writes
// nothing). awTakeDigest therefore asks the database whether anything has committed since the
// last digest of this handle and, if not, returns that digest. The token is read BEFORE the
// full digest and stored with it, so a commit that lands between the two only makes the next
// call re-read (a false miss), never serve a stale digest. Any doubt (no token, an error, a
// different table list) is a miss. awTakeDigestFull is the plain read; the test below pins
// that the cache returns what it would.
package http

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// awDigestProbe is the per-handle cache: the change token of the last digest, the table list
// it covered and the digest itself.
type awDigestProbe struct {
	mu     sync.Mutex
	conn   *sql.Conn // SQLite only: data_version is per connection, so one is kept for reading it
	tables []string
	token  string
	last   *awDigest
	off    bool // no token can be read for this handle: every call is a full digest
}

var awDigestProbes sync.Map // *gorm.DB -> *awDigestProbe

// awDigestProbeFor returns the handle's probe, creating it on first use. A SQLite handle whose
// pool is capped at one connection (an in-memory database) gets no probe: holding that
// connection would starve every query.
func awDigestProbeFor(t *testing.T, db *gorm.DB) *awDigestProbe {
	if p, ok := awDigestProbes.Load(db); ok {
		return p.(*awDigestProbe)
	}
	p := &awDigestProbe{}
	if db.Dialector.Name() == "sqlite" {
		sdb, err := db.DB()
		if err != nil || sdb.Stats().MaxOpenConnections == 1 {
			p.off = true
		} else if c, err := sdb.Conn(context.Background()); err != nil {
			p.off = true
		} else {
			p.conn = c
			t.Cleanup(func() { _ = c.Close() })
		}
	}
	actual, _ := awDigestProbes.LoadOrStore(db, p)
	// The probe (its last digest, its connection) lives as long as the test that created it; a
	// later caller on the same handle then builds a fresh one instead of using a closed conn.
	t.Cleanup(func() { awDigestProbes.CompareAndDelete(db, actual) })
	return actual.(*awDigestProbe)
}

// changeToken is a string that differs whenever a transaction has committed to the database
// since the previous call: SQLite's data_version (another connection committed) or
// PostgreSQL's snapshot (an xid was assigned, which every committed write needs). ok is
// false when it cannot be read.
func (p *awDigestProbe) changeToken(db *gorm.DB) (string, bool) {
	if p.off {
		return "", false
	}
	switch db.Dialector.Name() {
	case "sqlite":
		var v int64
		if err := p.conn.QueryRowContext(context.Background(), "PRAGMA data_version").Scan(&v); err != nil {
			return "", false
		}
		return "sqlite:" + strconv.FormatInt(v, 10), true
	case "postgres":
		var s string
		if err := db.Raw("SELECT pg_current_snapshot()::text").Row().Scan(&s); err != nil {
			return "", false
		}
		return "pg:" + s, true
	}
	return "", false
}

// awTakeDigest is awTakeDigestFull unless the database has not changed since this handle's
// last digest of the same tables, in which case it is that digest. Callers only read a digest.
func awTakeDigest(t *testing.T, db *gorm.DB, tables []string) *awDigest {
	t.Helper()
	p := awDigestProbeFor(t, db)
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, ok := p.changeToken(db)
	if !ok && !p.off {
		t.Logf("awTakeDigest: change token unreadable, taking a full digest (cache bypassed)")
	}
	if ok && p.last != nil && tok == p.token && slices.Equal(tables, p.tables) {
		return p.last
	}
	d := awTakeDigestFull(t, db, tables)
	if ok {
		p.token, p.tables, p.last = tok, slices.Clone(tables), d
	} else {
		p.last = nil
	}
	return d
}

// awRequireCacheHit: on a shared Postgres server another database's commit moves the
// cluster-wide snapshot; a quiet step must hit once nothing has committed for one digest.
func awRequireCacheHit(t *testing.T, db *gorm.DB, tables []string) *awDigest {
	t.Helper()
	for range 50 {
		a := awTakeDigest(t, db, tables)
		if b := awTakeDigest(t, db, tables); a == b {
			return b
		}
	}
	t.Fatal("no cache hit in 50 quiet digest pairs")
	return nil
}

// awDigestsEqual compares two digests row by row on the hashes and the audit event ids.
func awDigestsEqual(a, b *awDigest) bool {
	if len(a.tables) != len(b.tables) || len(a.audit) != len(b.audit) {
		return false
	}
	for tb, ar := range a.tables {
		br, ok := b.tables[tb]
		if !ok || len(ar) != len(br) {
			return false
		}
		for i := range ar {
			if ar[i].hash != br[i].hash {
				return false
			}
		}
	}
	for id := range a.audit {
		if _, ok := b.audit[id]; !ok {
			return false
		}
	}
	return true
}

// TestAWDigestCacheMatchesFullDigest drives a world through no change, a write by another
// connection (a row created on the other replica's handle), a write through the router, and
// no change again, and requires at each step that the cached digest equals a full one, that a
// quiet step is served from the cache (same pointer) and that every change shows up in awDiff.
func TestAWDigestCacheMatchesFullDigest(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			w := newAWWorld(t, backend, 2)
			db := w.b.db
			tables := awTables(t, db)

			d0 := awTakeDigest(t, db, tables)
			require.True(t, awDigestsEqual(d0, awTakeDigestFull(t, db, tables)), "first digest differs from a full one")
			d1 := awRequireCacheHit(t, db, tables)
			require.True(t, awDigestsEqual(d0, d1), "quiet step changed the digest")

			require.NoError(t, w.a.db.Create(&models.Project{Name: "aw-digest-probe-direct"}).Error)
			d2 := awTakeDigest(t, db, tables)
			require.NotSame(t, d1, d2, "a commit must invalidate the cache")
			require.True(t, awDigestsEqual(d2, awTakeDigestFull(t, db, tables)), "digest after a write differs from a full one")
			require.NotEmpty(t, awDiff(d1, d2, 0), "the write is not visible in the diff")

			code, body := awDo(w.b, "POST", w.tokens["admin"], "/api/v1/projects", []byte(`{"name":"aw-digest-probe-routed"}`))
			require.Less(t, code, 300, body)
			d3 := awTakeDigest(t, db, tables)
			require.NotSame(t, d2, d3)
			require.True(t, awDigestsEqual(d3, awTakeDigestFull(t, db, tables)), "digest after a routed write differs from a full one")
			require.NotEmpty(t, awDiff(d2, d3, 0), "the routed write is not visible in the diff")

			d4 := awRequireCacheHit(t, db, tables)
			require.True(t, awDigestsEqual(d3, d4), "quiet step changed the digest")
			require.True(t, awDigestsEqual(d4, awTakeDigestFull(t, db, tables)))

			d5 := awTakeDigest(t, db, tables[:len(tables)-1])
			require.NotSame(t, d4, d5, "a different table list must never be served from the cache")
		})
	}
}
