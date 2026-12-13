package acmecert

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestCachedLeaves_OneEntryPerName: the per-name reader lists every configured
// domain in order, each with its own certificate or its own reason, so a name
// that expires later than another, or has none yet, stays visible. It is
// read-only like CachedLeaf, and CachedLeaf still judges the weakest name.
func TestCachedLeaves_OneEntryPerName(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	const other = "api.keyorix.com"
	src, db, ct := leafSource(t, now, testDomain, other)
	put(t, src, testDomain, certPEM(t, testDomain, now.Add(80*24*time.Hour)))

	leaves := src.CachedLeaves()
	require.Len(t, leaves, 2)
	require.Equal(t, testDomain, leaves[0].Name)
	require.NoError(t, leaves[0].Err)
	require.Equal(t, []string{testDomain}, leaves[0].Leaf.DNSNames)
	require.Equal(t, other, leaves[1].Name)
	require.Nil(t, leaves[1].Leaf)
	requireUnobservable(t, leaves[1].Err, "no ACME certificate for api.keyorix.com")

	_, err := src.CachedLeaf()
	requireUnobservable(t, err, "no ACME certificate for api.keyorix.com")

	put(t, src, other, certPEM(t, other, now.Add(20*24*time.Hour)))
	before := cacheRows(t, db)
	leaves = src.CachedLeaves()
	require.Len(t, leaves, 2)
	require.NoError(t, leaves[0].Err)
	require.NoError(t, leaves[1].Err)
	require.Equal(t, []string{other}, leaves[1].Leaf.DNSNames)
	first, err := src.CachedLeaf()
	require.NoError(t, err)
	require.Equal(t, []string{other}, first.DNSNames, "CachedLeaf is the one expiring first")

	require.Zero(t, ct.n.Load(), "CachedLeaves contacted the CA")
	require.Equal(t, before, cacheRows(t, db), "CachedLeaves wrote to acme_cache")
}
