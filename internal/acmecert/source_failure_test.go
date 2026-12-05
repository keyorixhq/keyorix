package acmecert

// source_failure_test.go: the acme row of the ADR-126 2.14 failure table and
// the tls.acme_certificate_obtained audit record (PR-11 item 4).

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestSource_FirstIssuanceFailureHasNoFallback (ADR-126 2.14, acme: "never
// falls back to a self-signed certificate"): while the CA refuses, the name
// gets a handshake error, the log says so loudly and the lease is released
// so another replica can try at once.
func TestSource_FirstIssuanceFailureHasNoFallback(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	ca.FailOrders.Store(true)
	path := newDBPath(t)
	dek := newSealer(t)
	r := newReplica(t, ca, path, "443", dek)
	ca.TLSALPNAddr = func(string) string { return r.addr }

	require.False(t, r.src.Check(context.Background()))
	_, err := handshake(r.addr, testDomain, ca)
	require.Error(t, err, "no certificate of any kind is served without the ACME one")
	assert.Contains(t, r.logs.text(), "NO CERTIFICATE for "+testDomain)
	assert.Contains(t, r.logs.text(), "never serves a self-signed certificate")

	var leases int64
	require.NoError(t, openSQLite(t, path).Model(&models.ACMECacheEntry{}).Where("name LIKE ?", leasePrefix+"%").Count(&leases).Error)
	assert.Zero(t, leases)

	// autocert keeps a failed order for a minute before it tries again (Run
	// backs off a minute too); a restarted server tries at once.
	ca.FailOrders.Store(false)
	restarted := newReplica(t, ca, path, "443", dek)
	ca.TLSALPNAddr = func(string) string { return restarted.addr }
	require.True(t, restarted.src.Check(context.Background()), restarted.logs.text())
	_, err = handshake(restarted.addr, testDomain, ca)
	require.NoError(t, err)
}

// TestSource_AuditBeforeServe: a certificate whose audit record cannot be
// written is neither stored nor served; once the audit log is back it gets
// its record and is served.
func TestSource_AuditBeforeServe(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	path := newDBPath(t)
	r := newReplica(t, ca, path, "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return r.addr }
	r.audit.fail.Store(true)

	require.False(t, r.src.Check(context.Background()))
	_, err := handshake(r.addr, testDomain, ca)
	require.Error(t, err, "an unaudited certificate must not be served")
	var certs int64
	require.NoError(t, openSQLite(t, path).Model(&models.ACMECacheEntry{}).Where("name = ?", testDomain).Count(&certs).Error)
	assert.Zero(t, certs, "an unaudited certificate must not be stored for the other replicas")
	assert.Contains(t, r.logs.text(), "NOT served: its tls.acme_certificate_obtained audit record could not be written")

	r.audit.fail.Store(false)
	leaf, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err)
	recs := r.audit.records()
	require.Len(t, recs, 1)
	assert.Equal(t, leaf.SerialNumber.Text(16), recs[0].Serial)
}

// TestSource_RenewalFailureKeepsCachedCertificate (ADR-126 2.14, acme: a
// failed renewal keeps the cached certificate): a certificate inside the
// renewal window is still served while the CA refuses the renewal, and the
// check says the renewal is overdue.
func TestSource_RenewalFailureKeepsCachedCertificate(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	ca.FailOrders.Store(true)
	path := newDBPath(t)
	r := newReplica(t, ca, path, "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return r.addr }
	now := time.Now()
	seeded := ca.IssueEntryValidity(t, testDomain, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour)) // 90 days, 10 left: renewal due
	require.NoError(t, r.src.cache.Put(context.Background(), testDomain, seeded))

	before, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return ca.FailedOrders() > 0 }, 10*time.Second, 20*time.Millisecond, "autocert must attempt the renewal")

	after, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err, "a failed renewal must keep serving the cached certificate")
	assert.Equal(t, before.SerialNumber, after.SerialNumber)
	require.True(t, r.src.Check(context.Background()))
	assert.Contains(t, r.logs.text(), "RENEWAL OVERDUE for "+testDomain)
	assert.Empty(t, ca.Issued())
}

// TestSource_RenewalWritesAuditRecord: a successful renewal replaces the
// served certificate and writes its own tls.acme_certificate_obtained record.
func TestSource_RenewalWritesAuditRecord(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	r := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return r.addr }
	now := time.Now()
	require.NoError(t, r.src.cache.Put(context.Background(), testDomain,
		ca.IssueEntryValidity(t, testDomain, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour)))) // 90 days, 10 left: renewal due
	before, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err)

	require.Eventually(t, func() bool { return len(ca.Issued()) == 1 }, 10*time.Second, 20*time.Millisecond, "autocert must renew")
	require.Eventually(t, func() bool {
		after, err := handshake(r.addr, testDomain, ca)
		return err == nil && after.SerialNumber.Cmp(before.SerialNumber) != 0
	}, 10*time.Second, 20*time.Millisecond, "the renewed certificate is served without a restart")
	recs := r.audit.records()
	require.Len(t, recs, 2, "the seeded certificate and the renewal each have a record")
	assert.Equal(t, ca.Issued()[0].Serial, bigHexToDec(t, recs[1].Serial))
}

func bigHexToDec(t *testing.T, h string) string {
	t.Helper()
	var n big.Int
	_, ok := n.SetString(h, 16)
	require.True(t, ok)
	return n.String()
}

// TestSource_NilHello: the listener's metrics wrapper probes with no hello at
// build time (tlsmetrics.Wrap); that must be an error, not a panic or an order.
func TestSource_NilHello(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	r := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	_, err := r.src.GetCertificate(nil)
	require.Error(t, err)
	assert.Empty(t, ca.Issued())
}
