package acmecert

// lease_handshake_test.go: a certificate missing (or expired) behind another
// replica's lease must not stall the handshakes of every other name on a
// replica (REVIEW-5183-DEEP-1 F1), and a lease is released only for the
// domain whose order failed (LOW 1).

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme/autocert"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
)

const secondDomain = "b.keyorix.com"

// leaseReplica is newReplica on its own connection db, for the names
// testDomain and secondDomain.
func leaseReplica(t *testing.T, ca *acmefake.CA, db *gorm.DB, s Sealer) *replica {
	t.Helper()
	cfg := acmeConfig(ca.DirectoryURL(), "443")
	cfg.Server.Certificates.Names = []string{testDomain, secondDomain}
	r := &replica{audit: &fakeAuditor{}, logs: &logBuf{}}
	src, err := New(cfg, Deps{DB: db, Sealer: s, Audit: r.audit, Replica: "replica", HTTPClient: ca.HTTPClient(), Logf: r.logs.logf})
	require.NoError(t, err)
	r.src = src
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{GetCertificate: src.GetCertificate, NextProtos: src.NextProtos(), MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	r.addr = ln.Addr().String()
	return r
}

func countLeaseRows(t *testing.T, db *gorm.DB, c *Cache, name string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Table("acme_cache").Where("directory_id = ? AND name = ?", c.DirectoryID, leaseName(name)).Count(&n).Error)
	return n
}

// forEachDB runs f on SQLite (one file, a connection per replica) and on
// PostgreSQL (KEYORIX_TEST_PG_DSN, skipped without it).
func forEachDB(t *testing.T, f func(t *testing.T, open func() *gorm.DB)) {
	t.Run("sqlite", func(t *testing.T) {
		path := newDBPath(t)
		f(t, func() *gorm.DB { return openSQLite(t, path) })
	})
	t.Run("postgres", func(t *testing.T) {
		openPG(t) // skips without a DSN
		f(t, func() *gorm.DB { return openPG(t) })
	})
}

// TestSource_MissingNameBehindLeaseDoesNotBlockOtherNames (ADR-126 2.14,
// cached certificates keep being served): autocert reads a name it has no
// state for under its global state lock, so a replica that waited there for
// another replica's lease on a missing certificate stopped every handshake,
// for every name, until the holder wrote it or autocert's 5 minutes ran out.
// Any client can trigger it with the SNI of such a name. The handshake for
// that name now fails at once, the other names keep being served, the cold
// replica never orders, and it serves the holder's certificate once written.
func TestSource_MissingNameBehindLeaseDoesNotBlockOtherNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(t *testing.T, ca *acmefake.CA) []byte // secondDomain's row before the holder orders; nil = none
	}{
		{"missing", func(*testing.T, *acmefake.CA) []byte { return nil }},
		{"expired", func(t *testing.T, ca *acmefake.CA) []byte {
			now := time.Now()
			return ca.IssueEntryValidity(t, secondDomain, now.Add(-91*24*time.Hour), now.Add(-time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachDB(t, func(t *testing.T, open func() *gorm.DB) {
				clearEABEnv(t)
				ca := acmefake.New(t)
				ca.FailOrders.Store(true)
				ctx := context.Background()
				dek := newSealer(t)

				holder := leaseReplica(t, ca, open(), dek)
				now := time.Now()
				require.NoError(t, holder.src.cache.Put(ctx, testDomain, ca.IssueEntryValidity(t, testDomain, now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))))
				if seed := tc.seed(t, ca); seed != nil {
					require.NoError(t, holder.src.cache.Put(ctx, secondDomain, seed))
				}
				holder.src.cache.init()
				got, err := holder.src.cache.tryLease(ctx, secondDomain)
				require.NoError(t, err)
				require.True(t, got, "the other replica is ordering "+secondDomain)

				cold := leaseReplica(t, ca, open(), dek)
				ca.TLSALPNAddr = func(string) string { return cold.addr }
				_, err = handshake(cold.addr, testDomain, ca)
				require.NoError(t, err, "warm-up: "+testDomain+" has a valid certificate")

				bDone := make(chan time.Duration, 1)
				go func() {
					start := time.Now()
					_, err := handshake(cold.addr, secondDomain, ca)
					assert.Error(t, err, secondDomain+" has no certificate on this replica yet")
					bDone <- time.Since(start)
				}()
				time.Sleep(300 * time.Millisecond)

				start := time.Now()
				_, err = handshake(cold.addr, testDomain, ca)
				require.NoError(t, err, testDomain+" is served while "+secondDomain+" waits for another replica")
				assert.Less(t, time.Since(start), 2*time.Second)
				select {
				case d := <-bDone:
					assert.Less(t, d, 2*time.Second, "the handshake for "+secondDomain+" fails at once, it does not wait for the lease")
				case <-time.After(6 * time.Second):
					t.Fatal("the handshake for " + secondDomain + " did not end")
				}
				assert.Zero(t, ca.FailedOrders(), "only the lease holder orders")
				assert.EqualValues(t, 1, countLeaseRows(t, holder.src.cache.DB, holder.src.cache, secondDomain), "the holder keeps its lease")

				require.NoError(t, holder.src.cache.Put(ctx, secondDomain, ca.IssueEntry(t, secondDomain, 90*24*time.Hour)))
				require.Eventually(t, func() bool {
					_, err := handshake(cold.addr, secondDomain, ca)
					return err == nil
				}, 10*time.Second, 50*time.Millisecond, "the replica serves the certificate the lease holder obtained")
				assert.Zero(t, ca.FailedOrders())
				assert.Empty(t, ca.Issued(), "the cold replica never ordered")
			})
		})
	}
}

// TestSource_FailedHandshakeOrderReleasesItsLease: an order started from a
// handshake that fails drops its lease at once, so another replica (or the
// next handshake) can try without waiting the lease's 6 minutes.
func TestSource_FailedHandshakeOrderReleasesItsLease(t *testing.T) {
	forEachDB(t, func(t *testing.T, open func() *gorm.DB) {
		clearEABEnv(t)
		ca := acmefake.New(t)
		ca.FailOrders.Store(true)
		db := open()
		r := leaseReplica(t, ca, db, newSealer(t))
		ca.TLSALPNAddr = func(string) string { return r.addr }

		_, err := handshake(r.addr, secondDomain, ca)
		require.Error(t, err)
		require.Positive(t, ca.FailedOrders(), "the handshake ordered and the CA refused")
		require.Eventually(t, func() bool { return countLeaseRows(t, db, r.src.cache, secondDomain) == 0 }, 5*time.Second, 20*time.Millisecond,
			"the failed order's lease is released")
	})
}

// TestSource_CheckReleasesOnlyTheFailedDomainsLease (LOW 1): a failed
// domain in Check releases that domain's lease only, not a lease this
// replica holds for another domain it is renewing.
func TestSource_CheckReleasesOnlyTheFailedDomainsLease(t *testing.T) {
	forEachDB(t, func(t *testing.T, open func() *gorm.DB) {
		clearEABEnv(t)
		ca := acmefake.New(t)
		ca.FailOrders.Store(true)
		ctx := context.Background()
		db := open()
		r := leaseReplica(t, ca, db, newSealer(t))
		ca.TLSALPNAddr = func(string) string { return r.addr }
		now := time.Now()
		require.NoError(t, r.src.cache.Put(ctx, testDomain, ca.IssueEntryValidity(t, testDomain, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))))
		got, err := r.src.cache.tryLease(ctx, testDomain) // the renewal of testDomain, in progress
		require.NoError(t, err)
		require.True(t, got)

		assert.False(t, r.src.Check(ctx), secondDomain+" has no certificate")
		assert.EqualValues(t, 1, countLeaseRows(t, db, r.src.cache, testDomain), "the lease of the renewal in progress stays")
		assert.Zero(t, countLeaseRows(t, db, r.src.cache, secondDomain), "the failed domain's lease is released")
	})
}

// blockingAuditor counts writes and holds each until release is closed.
type blockingAuditor struct {
	calls   atomic.Int64
	release chan struct{}
}

func (a *blockingAuditor) AuditTLSACMECertificateObtained(context.Context, Obtained) error {
	a.calls.Add(1)
	<-a.release
	return nil
}

// TestSource_ConcurrentAuditsOfOneCertificateShareOneWrite (LOW 3): parallel
// first handshakes of a certificate not yet audited write one
// tls.acme_certificate_obtained record, not one each.
func TestSource_ConcurrentAuditsOfOneCertificateShareOneWrite(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	aud := &blockingAuditor{release: make(chan struct{})}
	src, err := New(acmeConfig(ca.DirectoryURL(), "443"), Deps{DB: openSQLite(t, newDBPath(t)), Sealer: newSealer(t), Audit: aud, Logf: t.Logf})
	require.NoError(t, err)
	leaf, err := leafOf(ca.IssueEntry(t, testDomain, 90*24*time.Hour))
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { assert.NoError(t, src.ensureAudited(context.Background(), leaf)) })
	}
	require.Eventually(t, func() bool { return aud.calls.Load() >= 1 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond) // the other seven are inside ensureAudited by now
	close(aud.release)
	wg.Wait()
	assert.EqualValues(t, 1, aud.calls.Load(), "one record for one certificate")
	require.NoError(t, src.ensureAudited(context.Background(), leaf))
	assert.EqualValues(t, 1, aud.calls.Load(), "an audited certificate is not recorded again")
}

// TestCache_LegacyAccountKeyMissTakesNoLease: autocert reads
// "acme_account.key" after a miss on "acme_account+key"; nothing is ever
// written under the legacy name, so a lease taken on it would stay until it
// expired.
func TestCache_LegacyAccountKeyMissTakesNoLease(t *testing.T) {
	db := openSQLite(t, newDBPath(t))
	c := newCache(db, newSealer(t), "https://ca.example/dir")
	_, err := c.Get(context.Background(), "acme_account.key")
	require.ErrorIs(t, err, autocert.ErrCacheMiss)
	assert.Zero(t, countLeaseRows(t, db, c, "acme_account.key"))
}
