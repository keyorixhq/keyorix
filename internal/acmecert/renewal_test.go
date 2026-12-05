package acmecert

// renewal_test.go: when a certificate is due for renewal, and which replica
// renews it (coordinator review of #5183, blockers 1 and 2).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
)

// TestSource_ShortLivedCertificateIsNotReissued: a CA issuing 24-hour
// certificates (step-ca's default) gets one order, not an issuance loop. A
// fixed 30-day renewal window made every certificate living less than 30
// days due the moment it was issued: 1644 certificates and as many audit
// records within 5 seconds of one handshake.
func TestSource_ShortLivedCertificateIsNotReissued(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	ca.CertLifetime = 24 * time.Hour
	r := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return r.addr }

	require.True(t, r.src.Check(context.Background()), r.logs.text())
	require.Never(t, func() bool { return len(ca.Issued()) > 1 }, 2*time.Second, 20*time.Millisecond,
		"a fresh 24-hour certificate is not due for renewal: it must not be ordered again")
	assert.Len(t, ca.Issued(), 1)
	assert.Len(t, r.audit.records(), 1, "one certificate, one tls.acme_certificate_obtained record")
	require.True(t, r.src.Check(context.Background()))
	assert.NotContains(t, r.logs.text(), "RENEWAL OVERDUE")
}

// TestSource_ColdReplicaServesValidCertificateDuringOtherReplicasLease
// (ADR-126 2.14: a pending or failed renewal keeps serving the cached
// certificate): a replica that starts while another replica holds the
// renewal lease serves the still-valid cached certificate at once instead of
// waiting for the lease under autocert's global state lock; it does not
// order while the other replica holds the lease, and it picks up the
// certificate that replica renews.
func TestSource_ColdReplicaServesValidCertificateDuringOtherReplicasLease(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	ca.FailOrders.Store(true)
	path := newDBPath(t)
	dek := newSealer(t)
	ctx := context.Background()

	holder := newReplica(t, ca, path, "443", dek)
	now := time.Now()
	seeded := ca.IssueEntryValidity(t, testDomain, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour)) // 90 days, 10 left: due
	require.NoError(t, holder.src.cache.Put(ctx, testDomain, seeded))
	holder.src.cache.init()
	got, err := holder.src.cache.tryLease(ctx, testDomain)
	require.NoError(t, err)
	require.True(t, got, "the other replica holds the renewal lease")

	cold := newReplica(t, ca, path, "443", dek)
	ca.TLSALPNAddr = func(string) string { return cold.addr }
	start := time.Now()
	before, err := handshake(cold.addr, testDomain, ca)
	require.NoError(t, err, "the cached certificate is still valid: it must be served while another replica renews")
	assert.Less(t, time.Since(start), 2*time.Second, "served at once, not after waiting for the lease")
	require.Never(t, func() bool { return ca.FailedOrders() > 0 }, 1500*time.Millisecond, 20*time.Millisecond,
		"only the lease holder orders")

	ca.FailOrders.Store(false)
	renewed := ca.IssueEntry(t, testDomain, 90*24*time.Hour)
	require.NoError(t, holder.src.cache.Put(ctx, testDomain, renewed))
	require.Eventually(t, func() bool {
		after, err := handshake(cold.addr, testDomain, ca)
		return err == nil && after.SerialNumber.Cmp(before.SerialNumber) != 0
	}, 10*time.Second, 20*time.Millisecond, "the replica serves the certificate the lease holder renewed")
	assert.Empty(t, ca.Issued(), "the cold replica never ordered")
}
