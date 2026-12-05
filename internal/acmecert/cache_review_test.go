package acmecert

// cache_review_test.go: the non-blocking items of the coordinator review of
// #5183 (lease name length, challenge token errors, a failed write's lease,
// directory URL spellings, the TLS-ALPN-01 host check).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestCache_LeaseNameFitsTheColumn: the lease of the longest entry name (a
// 253-character domain with "+rsa") fits acme_cache.name (size 255).
func TestCache_LeaseNameFitsTheColumn(t *testing.T) {
	label := strings.Repeat("a", 63)
	domain := strings.Join([]string{label, label, label, strings.Repeat("b", 61)}, ".")
	require.Len(t, domain, 253)
	for _, name := range []string{domain, domain + "+rsa", domain + "+token", "acme_account+key"} {
		ln := leaseName(name)
		assert.LessOrEqual(t, len(ln), 255, name)
		assert.Equal(t, kindLease, kindOf(ln))
		assert.NotEqual(t, kindLease, kindOf(name))
	}
}

// TestCache_TokenReadErrorIsGeneric: autocert's HTTP-01 handler writes a
// token read error to the unauthenticated client, so it must not carry the
// database's text; the text is logged instead.
func TestCache_TokenReadErrorIsGeneric(t *testing.T) {
	db := openSQLite(t, newDBPath(t))
	c := newCache(db, newSealer(t), "https://ca.example/dir")
	var logged []string
	c.Logf = func(f string, a ...any) { logged = append(logged, f) }
	require.NoError(t, db.Migrator().DropTable(&models.ACMECacheEntry{}))

	_, err := c.Get(context.Background(), "tok+http-01")
	require.ErrorIs(t, err, errTokenUnavailable)
	assert.NotContains(t, err.Error(), "acme_cache")
	assert.NotContains(t, err.Error(), "no such table")
	assert.NotEmpty(t, logged)

	_, err = c.Get(context.Background(), testDomain)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errTokenUnavailable, "a certificate read error reaches the server log in full")
}

// TestCache_FailedPutReleasesTheLease: a renewal whose audit write fails
// releases its lease, so another replica can renew at once rather than after
// the lease's 6 minutes.
func TestCache_FailedPutReleasesTheLease(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t, newDBPath(t))
	c := newCache(db, newSealer(t), "https://ca.example/dir")
	require.NoError(t, c.Put(ctx, testDomain, certPEM(t, testDomain, time.Now().Add(10*24*time.Hour))))
	_, err := c.Get(ctx, testDomain) // the renewal read: takes the lease
	require.NoError(t, err)
	countLeases := func() int64 {
		var n int64
		require.NoError(t, db.Model(&models.ACMECacheEntry{}).Where("name LIKE ?", leasePrefix+"%").Count(&n).Error)
		return n
	}
	require.EqualValues(t, 1, countLeases())

	c.OnObtained = func(context.Context, *x509.Certificate) error { return errors.New("audit sink down") }
	require.Error(t, c.Put(ctx, testDomain, certPEM(t, testDomain, time.Now().Add(90*24*time.Hour))))
	assert.Zero(t, countLeases(), "the failed renewal's lease is released")
}

// TestDirectoryID_Normalised: spellings of one directory URL share a cache;
// another path is another directory.
func TestDirectoryID_Normalised(t *testing.T) {
	want := DirectoryID("https://ca.example/acme/directory")
	for _, u := range []string{"HTTPS://CA.Example/acme/directory", "https://ca.example:443/acme/directory", " https://ca.example/acme/directory "} {
		assert.Equal(t, want, DirectoryID(u), u)
	}
	assert.NotEqual(t, want, DirectoryID("https://ca.example/acme/Directory"))
	assert.NotEqual(t, want, DirectoryID("https://ca.example:8443/acme/directory"))
}

// TestSource_TLSALPNChallengeForOtherNameQueriesNothing: a challenge hello
// for a name this server does not serve is refused before autocert reads
// the database (any client can send one, on every handshake).
func TestSource_TLSALPNChallengeForOtherNameQueriesNothing(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	r := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	var queries atomic.Int64
	require.NoError(t, r.src.cache.DB.Callback().Query().Before("gorm:query").Register("count_acme_queries", func(*gorm.DB) { queries.Add(1) }))

	_, err := r.src.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com", SupportedProtos: []string{acme.ALPNProto}})
	require.Error(t, err)
	assert.Zero(t, queries.Load(), "no database read for a name outside server.certificates.names")

	_, err = r.src.GetCertificate(&tls.ClientHelloInfo{ServerName: strings.ToUpper(testDomain) + ".", SupportedProtos: []string{acme.ALPNProto}})
	require.Error(t, err, "no challenge is pending")
	assert.Positive(t, queries.Load(), "a configured name (any case, trailing dot) still reaches autocert's token lookup")
}
