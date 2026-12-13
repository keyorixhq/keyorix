package acmecert

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// countingTransport fails and counts every request: CachedLeaf must make none.
type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("CachedLeaf must not contact the CA")
}

// leafSource is a source for domains on a fresh SQLite database whose HTTP
// client counts requests, with its clock at now.
func leafSource(t *testing.T, now time.Time, domains ...string) (*Source, *gorm.DB, *countingTransport) {
	t.Helper()
	cfg := acmeConfig("https://ca.corp.example/acme/directory", "443")
	cfg.Server.Certificates.Names = domains
	db := openSQLite(t, newDBPath(t))
	ct := &countingTransport{}
	src, err := New(cfg, Deps{DB: db, Sealer: newSealer(t), Audit: &fakeAuditor{}, Replica: "r1",
		HTTPClient: &http.Client{Transport: ct}, Logf: (&logBuf{}).logf})
	require.NoError(t, err)
	src.now = func() time.Time { return now }
	return src, db, ct
}

// put stores an autocert certificate entry (key then chain) under name.
func put(t *testing.T, src *Source, name string, data []byte) {
	t.Helper()
	require.NoError(t, src.cache.Put(context.Background(), name, data))
}

// cacheRows is the acme_cache entry names.
func cacheRows(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	var names []string
	require.NoError(t, db.Model(&models.ACMECacheEntry{}).Order("name").Pluck("name", &names).Error)
	return names
}

func requireUnobservable(t *testing.T, err error, want string) {
	t.Helper()
	var u *servercert.UnobservableError
	require.ErrorAs(t, err, &u)
	require.Contains(t, u.Reason, want)
}

// TestCachedLeaf_ReadsTheCacheOnly: every outcome of CachedLeaf, each with no
// request to the CA, no lease and no row written. A domain without a
// certificate autocert would serve (none, expired, not yet valid, another
// name's) is Unobservable with its reason, never a leaf; with every domain
// served, the leaf is the one that expires first.
func TestCachedLeaf_ReadsTheCacheOnly(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	const other = "api.keyorix.com"
	cases := []struct {
		name    string
		domains []string
		seed    func(t *testing.T, src *Source)
		want    string // reason; "" means a leaf
		leafFor string
	}{
		{name: "nothing obtained yet", domains: []string{testDomain},
			want: "no ACME certificate for demo.keyorix.com has been obtained from ca.corp.example yet"},
		{name: "expired", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) { put(t, src, testDomain, certPEM(t, testDomain, now.Add(-time.Hour))) },
			want: "expired on 2026-12-08 and is not served"},
		{name: "not yet valid", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(91*24*time.Hour)))
			},
			want: "is not valid until 2026-12-09 and is not served"},
		{name: "another name's certificate", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) { put(t, src, testDomain, certPEM(t, other, now.Add(60*24*time.Hour))) },
			want: "under demo.keyorix.com does not cover that name"},
		{name: "one of two domains missing", domains: []string{testDomain, other},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(60*24*time.Hour)))
			},
			want: "no ACME certificate for api.keyorix.com"},
		{name: "served", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(60*24*time.Hour)))
			},
			leafFor: testDomain},
		{name: "two domains: the one expiring first", domains: []string{testDomain, other},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(80*24*time.Hour)))
				put(t, src, other, certPEM(t, other, now.Add(20*24*time.Hour)))
			},
			leafFor: other},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, db, ct := leafSource(t, now, c.domains...)
			if c.seed != nil {
				c.seed(t, src)
			}
			before := cacheRows(t, db)
			for range 3 {
				leaf, err := src.CachedLeaf()
				if c.want != "" {
					require.Nil(t, leaf)
					requireUnobservable(t, err, c.want)
					continue
				}
				require.NoError(t, err)
				require.Equal(t, []string{c.leafFor}, leaf.DNSNames)
			}
			require.Zero(t, ct.n.Load(), "CachedLeaf contacted the CA")
			after := cacheRows(t, db)
			require.Equal(t, before, after, "CachedLeaf wrote to acme_cache")
			for _, n := range after {
				require.False(t, strings.HasPrefix(n, leasePrefix), "CachedLeaf took a lease: %s", n)
			}
		})
	}
}

// TestCachedLeaf_FailureIsNotAState: an entry that does not decrypt with this
// server's key, and an unreadable database, are errors (logged by the
// readers), never an UnobservableError and never a leaf.
func TestCachedLeaf_FailureIsNotAState(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	t.Run("another key", func(t *testing.T) {
		src, _, _ := leafSource(t, now, testDomain)
		put(t, src, testDomain, certPEM(t, testDomain, now.Add(60*24*time.Hour)))
		src.cache.Sealer = newSealer(t)
		leaf, err := src.CachedLeaf()
		require.Nil(t, leaf)
		require.ErrorContains(t, err, "does not decrypt with this server's key")
		require.False(t, errors.As(err, new(*servercert.UnobservableError)))
	})
	t.Run("database closed", func(t *testing.T) {
		src, db, _ := leafSource(t, now, testDomain)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		require.NoError(t, sqlDB.Close())
		leaf, err := src.CachedLeaf()
		require.Nil(t, leaf)
		require.Error(t, err)
		require.False(t, errors.As(err, new(*servercert.UnobservableError)))
	})
}
