package acmecert

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme/autocert"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const testDomain = "demo.keyorix.com"

func newCache(db *gorm.DB, s Sealer, dir string) *Cache {
	return &Cache{DB: db, Sealer: s, DirectoryID: DirectoryID(dir), DirectoryHost: "ca.example", leasePoll: 10 * time.Millisecond}
}

// TestCache_EncryptedAtRestAndBound: every entry is sealed (no PEM, no key
// in the row), opens only under its own name and directory, and a sealed
// entry that does not open is an error, never a miss (a miss would make
// autocert order over it).
func TestCache_EncryptedAtRestAndBound(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t, newDBPath(t))
	s := newSealer(t)
	c := newCache(db, s, "https://ca.example/dir")

	data := certPEM(t, testDomain, time.Now().Add(80*24*time.Hour))
	require.NoError(t, c.Put(ctx, testDomain, data))
	require.NoError(t, c.Put(ctx, "acme_account+key", []byte("-----BEGIN EC PRIVATE KEY-----\naccount\n-----END EC PRIVATE KEY-----\n")))

	got, err := c.Get(ctx, testDomain)
	require.NoError(t, err)
	assert.Equal(t, data, got)

	var rows []models.ACMECacheEntry
	require.NoError(t, db.Find(&rows).Error)
	require.Len(t, rows, 2)
	for _, r := range rows {
		for _, plain := range []string{"PRIVATE KEY", "CERTIFICATE", "account"} {
			assert.False(t, bytes.Contains(r.DataEnc, []byte(plain)), "row %s holds %q in the clear", r.Name, plain)
		}
		assert.Equal(t, "ca.example", r.DirectoryHost)
	}

	// The certificate row, moved to another name, does not open: an error, not a miss.
	require.NoError(t, db.Model(&models.ACMECacheEntry{}).Where("name = ?", testDomain).Update("name", "other.keyorix.com").Error)
	_, err = c.Get(ctx, "other.keyorix.com")
	require.Error(t, err)
	assert.NotErrorIs(t, err, autocert.ErrCacheMiss)
	assert.Contains(t, err.Error(), "does not decrypt")
}

// TestCache_ScopedPerDirectory: a certificate cached for one directory (a
// staging CA) is never served after switching to another (production).
func TestCache_ScopedPerDirectory(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t, newDBPath(t))
	s := newSealer(t)
	staging := newCache(db, s, "https://acme-staging-v02.api.letsencrypt.org/directory")
	require.NoError(t, staging.Put(ctx, testDomain, certPEM(t, testDomain, time.Now().Add(80*24*time.Hour))))

	prod := newCache(db, s, "https://acme-v02.api.letsencrypt.org/directory")
	_, err := prod.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss, "another directory's certificate must be a miss")
}

// TestCache_PutAuditsBeforeWriting: OnObtained runs before a certificate is
// written; when it fails nothing is written and Put fails (autocert then
// keeps the certificate it had). Account keys and tokens are not audited.
func TestCache_PutAuditsBeforeWriting(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t, newDBPath(t))
	c := newCache(db, newSealer(t), "https://ca.example/dir")
	var audited []*x509.Certificate
	auditErr := errors.New("audit sink down")
	fail := true
	c.OnObtained = func(_ context.Context, leaf *x509.Certificate) error {
		if fail {
			return auditErr
		}
		audited = append(audited, leaf)
		return nil
	}

	data := certPEM(t, testDomain, time.Now().Add(80*24*time.Hour))
	require.ErrorIs(t, c.Put(ctx, testDomain, data), auditErr)
	var n int64
	require.NoError(t, db.Model(&models.ACMECacheEntry{}).Where("name = ?", testDomain).Count(&n).Error)
	assert.Zero(t, n, "a certificate whose audit failed must not be stored")

	require.NoError(t, c.Put(ctx, "acme_account+key", []byte("k")), "an account key is not a certificate")
	require.NoError(t, c.Put(ctx, "tok+http-01", []byte("t")))
	assert.Empty(t, audited)

	fail = false
	require.NoError(t, c.Put(ctx, testDomain, data))
	require.Len(t, audited, 1)
	assert.Equal(t, []string{testDomain}, audited[0].DNSNames)
	var row models.ACMECacheEntry
	require.NoError(t, db.First(&row, "name = ?", testDomain).Error)
	require.NotNil(t, row.NotAfter)
	assert.WithinDuration(t, audited[0].NotAfter, *row.NotAfter, time.Second)

	require.Error(t, c.Put(ctx, leaseName(testDomain), []byte("x")), "lease names are reserved")
}

// TestCache_OneReplicaOrdersAMissingEntry is the replica coordination on two
// independent connections (two replicas): both miss the account key; exactly
// one gets the miss (it orders), the other waits and receives what the first
// wrote instead of ordering its own. For a certificate, read on autocert's
// handshake path, the other does not wait (it would hold autocert's lock for
// every name): it fails that read at once and gets the certificate on the next.
func TestCache_OneReplicaOrdersAMissingEntry(t *testing.T) {
	path := newDBPath(t)
	runOneOrders(t, openSQLite(t, path), openSQLite(t, path))
	runOneOrdersCertificate(t, openSQLite(t, path), openSQLite(t, path))
}

func TestCache_OneReplicaOrdersAMissingEntry_Postgres(t *testing.T) {
	a, b := openPG(t), openPG(t)
	require.NoError(t, a.Exec("DELETE FROM acme_cache").Error)
	runOneOrders(t, a, b)
	runOneOrdersCertificate(t, a, b)
}

func runOneOrdersCertificate(t *testing.T, dbA, dbB *gorm.DB) {
	t.Helper()
	ctx := context.Background()
	s := newSealer(t)
	a, b := newCache(dbA, s, "https://ca.example/cert-dir"), newCache(dbB, s, "https://ca.example/cert-dir")
	_, err := a.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss, "a takes the lease and orders")
	start := time.Now()
	_, err = b.Get(ctx, testDomain)
	require.ErrorIs(t, err, errObtainingElsewhere, "b neither orders nor waits")
	assert.NotErrorIs(t, err, autocert.ErrCacheMiss)
	assert.Less(t, time.Since(start), time.Second)

	issued := certPEM(t, testDomain, time.Now().Add(80*24*time.Hour))
	require.NoError(t, a.Put(ctx, testDomain, issued))
	got, err := b.Get(ctx, testDomain)
	require.NoError(t, err, "the next read gets what a wrote")
	assert.Equal(t, issued, got)
}

func runOneOrders(t *testing.T, dbA, dbB *gorm.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := newSealer(t)
	caches := []*Cache{newCache(dbA, s, "https://ca.example/dir"), newCache(dbB, s, "https://ca.example/dir")}

	type result struct {
		data []byte
		err  error
	}
	results := make([]result, 2)
	start := make(chan struct{})
	misses := make(chan int, 2)
	var wg sync.WaitGroup
	for i, c := range caches {
		wg.Go(func() {
			<-start
			d, err := c.Get(ctx, "acme_account+key")
			results[i] = result{d, err}
			if errors.Is(err, autocert.ErrCacheMiss) {
				misses <- i
			}
		})
	}
	close(start)
	var orderer int
	select {
	case orderer = <-misses:
	case <-ctx.Done():
		t.Fatal("neither replica got the miss")
	}
	issued := []byte("-----BEGIN EC PRIVATE KEY-----\naccount\n-----END EC PRIVATE KEY-----\n")
	require.NoError(t, caches[orderer].Put(ctx, "acme_account+key", issued))
	wg.Wait()

	other := 1 - orderer
	require.NoError(t, results[other].err, "the waiting replica must receive the account key, not a miss")
	assert.Equal(t, issued, results[other].data)
	var leases int64
	require.NoError(t, dbA.Model(&models.ACMECacheEntry{}).Where("name LIKE ?", leasePrefix+"%").Count(&leases).Error)
	assert.Zero(t, leases, "the lease is released when the entry is written")
}

// TestCache_ExpiredLeaseIsTakenOver: a replica that took the lease and died
// does not block the others past the lease's lifetime.
func TestCache_ExpiredLeaseIsTakenOver(t *testing.T) {
	ctx := context.Background()
	path := newDBPath(t)
	s := newSealer(t)
	dead := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	_, err := dead.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss)

	live := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	live.init()
	live.now = func() time.Time { return time.Now().Add(defaultLeaseTTL + time.Minute) }
	_, err = live.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss, "the expired lease is taken over and this replica orders")

	waitCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err = dead.Get(waitCtx, testDomain)
	require.ErrorIs(t, err, errObtainingElsewhere, "the old holder no longer orders: the new one holds the lease")
}

// TestCache_ReleaseLeases: after a failed order the lease is dropped at once,
// so another replica orders without waiting for it to expire.
func TestCache_ReleaseLeases(t *testing.T) {
	ctx := context.Background()
	path := newDBPath(t)
	s := newSealer(t)
	a := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	_, err := a.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss)
	a.ReleaseLeasesOf(ctx, testDomain)
	b := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	_, err = b.Get(ctx, testDomain)
	require.ErrorIs(t, err, autocert.ErrCacheMiss)
}

// TestCache_OneReplicaRenews: a certificate inside the renewal window is
// renewed by the replica holding the lease. The other replica's first read
// (autocert's handshake path) gets the still-valid certificate at once; its
// renewal read waits and gets the renewed certificate instead of ordering.
func TestCache_OneReplicaRenews(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := newDBPath(t)
	s := newSealer(t)
	a := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	b := newCache(openSQLite(t, path), s, "https://ca.example/dir")
	old := certPEM(t, testDomain, time.Now().Add(10*24*time.Hour)) // inside the 30-day window
	require.NoError(t, a.Put(ctx, testDomain, old))

	got, err := a.Get(ctx, testDomain)
	require.NoError(t, err)
	assert.Equal(t, old, got, "the lease holder gets the current certificate and renews it")
	var leases int64
	require.NoError(t, a.DB.Model(&models.ACMECacheEntry{}).Where("name LIKE ?", leasePrefix+"%").Count(&leases).Error)
	require.EqualValues(t, 1, leases, "a, which wrote the certificate, reads it as a renewal and takes the lease")

	first, err := b.Get(ctx, testDomain)
	require.NoError(t, err, "a first read is the handshake path: never blocked by a's lease")
	assert.Equal(t, old, first)

	done := make(chan []byte, 1)
	go func() {
		d, err := b.Get(ctx, testDomain)
		if err != nil {
			t.Error(err)
		}
		done <- d
	}()
	select {
	case <-done:
		t.Fatal("the other replica must wait for the renewal, not renew too")
	case <-time.After(100 * time.Millisecond):
	}
	renewed := certPEM(t, testDomain, time.Now().Add(90*24*time.Hour))
	require.NoError(t, a.Put(ctx, testDomain, renewed))
	assert.Equal(t, renewed, <-done)
}

// TestKindOf pins the names autocert uses, so a renamed entry kind (and with
// it an unaudited certificate) is caught when x/crypto is upgraded.
func TestKindOf(t *testing.T) {
	for name, want := range map[string]entryKind{
		"acme_account+key":    kindAccount,
		"acme_account.key":    kindAccount,
		testDomain:            kindCertificate,
		testDomain + "+rsa":   kindCertificate,
		testDomain + "+token": kindToken,
		"abc+http-01":         kindToken,
		leaseName(testDomain): kindLease,
	} {
		assert.Equal(t, want, kindOf(name), name)
	}
}
