//go:build !nogcp

package rotation

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeGCP struct {
	existing  []string                   // current user-managed key names (all enabled, no ValidAfterTime)
	existingK []gcpServiceAccountKeyInfo // takes precedence over existing when non-nil, for tests needing Disabled/ValidAfterTime
	newName   string
	newJSON   string
	createErr error
	createdAt string // saName passed to CreateKey
	deleted   []string
	deleteErr error // returned by every DeleteKey call when set
}

func (f *fakeGCP) ListKeys(_ context.Context, _ string) ([]gcpServiceAccountKeyInfo, error) {
	if f.existingK != nil {
		return append([]gcpServiceAccountKeyInfo(nil), f.existingK...), nil
	}
	keys := make([]gcpServiceAccountKeyInfo, len(f.existing))
	for i, name := range f.existing {
		keys[i] = gcpServiceAccountKeyInfo{Name: name}
	}
	return keys, nil
}
func (f *fakeGCP) CreateKey(_ context.Context, saName string) (string, string, error) {
	if f.createErr != nil {
		return "", "", f.createErr
	}
	f.createdAt = saName
	return f.newName, f.newJSON, nil
}
func (f *fakeGCP) DeleteKey(_ context.Context, keyName string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, keyName)
	return nil
}

func gcpWith(fake *fakeGCP, allowed ...string) *GCPServiceAccountKeyExecutor {
	e := NewGCPServiceAccountKeyExecutor("gcp", allowed)
	e.newClient = func(context.Context) (gcpKeyAPI, error) { return fake, nil }
	return e
}

func TestGCPSA_TypeAndName(t *testing.T) {
	e := NewGCPServiceAccountKeyExecutor("prod-gcp", nil)
	assert.Equal(t, "prod-gcp", e.Name())
	assert.Equal(t, "gcp-service-account", e.Type())
}

func TestGCPSA_RotateNotSupported(t *testing.T) {
	err := gcpWith(&fakeGCP{}, "svc-").Rotate(context.Background(), "svc-app@p.iam.gserviceaccount.com", "v")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GenerateUpstream")
}

func TestGCPSA_GenerateUpstream_NoPriorKeys(t *testing.T) {
	fake := &fakeGCP{newName: "projects/-/serviceAccounts/svc-app@p.iam.gserviceaccount.com/keys/NEW", newJSON: `{"type":"service_account"}`}
	v, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.NoError(t, err)
	assert.Equal(t, `{"type":"service_account"}`, v)
	assert.Equal(t, "projects/-/serviceAccounts/svc-app@p.iam.gserviceaccount.com", fake.createdAt)
	assert.Empty(t, fake.deleted)
}

func TestGCPSA_GenerateUpstream_DeletesPriorKeys(t *testing.T) {
	fake := &fakeGCP{existing: []string{"k/OLD1", "k/OLD2"}, newName: "k/NEW", newJSON: `{"k":"v"}`}
	_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"k/OLD1", "k/OLD2"}, fake.deleted, "all prior user-managed keys removed")
}

// TestGCPSA_GenerateUpstream_PriorDeleteFailureIsSurfaced: a prior key that cannot be
// deleted surfaces as a PartialRotationError carrying the new key and naming the leftover
// key in Leftover, which the INCOMPLETE audit row reads instead of the error text.
func TestGCPSA_GenerateUpstream_PriorDeleteFailureIsSurfaced(t *testing.T) {
	fake := &fakeGCP{existing: []string{"k/OLD1"}, newName: "k/NEW", newJSON: `{"k":"v"}`, deleteErr: errors.New("PermissionDenied: upstream detail")}
	v, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")

	require.Error(t, err)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial, "a cleanup failure must surface as PartialRotationError, not a clean success")
	assert.Contains(t, err.Error(), "k/OLD1")
	assert.Equal(t, []string{"k/OLD1"}, partial.Leftover, "the audit row names the leftover from Leftover, not from the error text")
	for _, l := range partial.Leftover {
		assert.NotContains(t, l, "PermissionDenied", "Leftover carries key names only, never the upstream error")
	}
	assert.Equal(t, `{"k":"v"}`, partial.Value, "the new key is carried on the error so it can still be stored")
	assert.Empty(t, v)
}

func TestGCPSA_GenerateUpstream_FreesSlotAtLimit(t *testing.T) {
	existing := make([]string, gcpServiceAccountMaxKeys) // at the limit
	for i := range existing {
		existing[i] = "k/OLD" + string(rune('A'+i))
	}
	fake := &fakeGCP{existing: existing, newName: "k/NEW", newJSON: `{"k":"v"}`}
	_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.NoError(t, err)
	// All prior keys deleted (one to free the slot, the rest after create).
	assert.Len(t, fake.deleted, gcpServiceAccountMaxKeys)
}

func TestEvictableServiceAccountKey_PrefersDisabledOverEnabled(t *testing.T) {
	keys := []gcpServiceAccountKeyInfo{
		{Name: "k/enabled-oldest", Disabled: false, ValidAfterTime: "2020-01-01T00:00:00Z"},
		{Name: "k/disabled", Disabled: true, ValidAfterTime: "2025-01-01T00:00:00Z"},
		{Name: "k/enabled-newest", Disabled: false, ValidAfterTime: "2026-01-01T00:00:00Z"},
	}
	// The naive prior[0] behavior this replaces would have evicted "k/enabled-oldest"
	// (whatever GCP's unspecified list ordering happened to return first) — a
	// different, WRONG answer from the disabled key, proving this test actually
	// distinguishes correct from incorrect eviction selection.
	assert.Equal(t, "k/disabled", evictableServiceAccountKey(keys))
}

// TestEvictableServiceAccountKey_SkipsNamelessKeys proves a key with no Name is
// skipped entirely as an eviction candidate — it can never be returned (there'd be
// nothing to pass to DeleteKey), and it must not shadow a later, real candidate by
// being treated as "the oldest seen so far".
func TestEvictableServiceAccountKey_SkipsNamelessKeys(t *testing.T) {
	keys := []gcpServiceAccountKeyInfo{
		{Name: "", Disabled: false, ValidAfterTime: "2000-01-01T00:00:00Z"}, // nameless: would look "oldest" if not skipped
		{Name: "k/real-oldest", Disabled: false, ValidAfterTime: "2020-01-01T00:00:00Z"},
		{Name: "k/newer", Disabled: false, ValidAfterTime: "2024-01-01T00:00:00Z"},
	}
	assert.Equal(t, "k/real-oldest", evictableServiceAccountKey(keys), "the nameless entry must never be selected, even though its timestamp is the oldest")
}

// TestEvictableServiceAccountKey_AllNameless proves the function returns "" (no
// candidate) when every key lacks a name, per its documented contract.
func TestEvictableServiceAccountKey_AllNameless(t *testing.T) {
	keys := []gcpServiceAccountKeyInfo{
		{Name: "", Disabled: false, ValidAfterTime: "2020-01-01T00:00:00Z"},
		{Name: "", Disabled: true, ValidAfterTime: "2021-01-01T00:00:00Z"},
	}
	assert.Empty(t, evictableServiceAccountKey(keys))
}

func TestEvictableServiceAccountKey_PrefersOldestWhenAllEnabled(t *testing.T) {
	keys := []gcpServiceAccountKeyInfo{
		{Name: "k/newest", Disabled: false, ValidAfterTime: "2026-01-01T00:00:00Z"},
		{Name: "k/oldest", Disabled: false, ValidAfterTime: "2020-01-01T00:00:00Z"},
		{Name: "k/middle", Disabled: false, ValidAfterTime: "2023-01-01T00:00:00Z"},
	}
	assert.Equal(t, "k/oldest", evictableServiceAccountKey(keys))
}

func TestGCPSA_GenerateUpstream_FreesSlotAtLimit_PrefersDisabledKey(t *testing.T) {
	existingK := make([]gcpServiceAccountKeyInfo, gcpServiceAccountMaxKeys)
	for i := range existingK {
		existingK[i] = gcpServiceAccountKeyInfo{
			Name:           "k/OLD" + string(rune('A'+i)),
			ValidAfterTime: "2020-01-01T00:00:00Z",
		}
	}
	// The one disabled key sorts last by name/order, so a prior[0]-style eviction
	// would never pick it — only the disabled-first preference does.
	existingK[len(existingK)-1].Disabled = true
	wantEvicted := existingK[len(existingK)-1].Name

	fake := &fakeGCP{existingK: existingK, newName: "k/NEW", newJSON: `{"k":"v"}`}
	_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.NoError(t, err)
	require.NotEmpty(t, fake.deleted)
	assert.Equal(t, wantEvicted, fake.deleted[0], "the disabled key must be freed first, not prior[0]")
}

func TestGCPSA_GenerateUpstream_Errors(t *testing.T) {
	t.Run("empty ref", func(t *testing.T) {
		_, err := gcpWith(&fakeGCP{}, "svc-").GenerateUpstream(context.Background(), "")
		require.Error(t, err)
	})
	t.Run("ref with path metacharacters rejected", func(t *testing.T) {
		for _, ref := range []string{
			"svc-app@p.iam.gserviceaccount.com/keys/x",     // path segment
			"svc-app@p.iam.gserviceaccount.com?query=x",    // query
			"svc-app@p.iam.gserviceaccount.com#fragment",   // fragment
			"svc-app@p.iam.gserviceaccount.com%2Fkeys%2Fx", // percent-encoded path
		} {
			fake := &fakeGCP{newJSON: "{}"}
			_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), ref)
			require.Error(t, err, "ref %q must be rejected", ref)
			assert.Contains(t, err.Error(), "resource path")
			assert.Empty(t, fake.createdAt, "a path-shaped ref %q never reaches GCP", ref)
		}
	})
	t.Run("fail-closed without allowed_refs", func(t *testing.T) {
		_, err := gcpWith(&fakeGCP{}).GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no allowed_refs")
	})
	t.Run("guardrail", func(t *testing.T) {
		fake := &fakeGCP{newJSON: "{}"}
		_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "root@p.iam.gserviceaccount.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not permitted")
		assert.Empty(t, fake.createdAt, "a disallowed ref never reaches GCP")
	})
	t.Run("create error propagates", func(t *testing.T) {
		fake := &fakeGCP{createErr: errors.New("PermissionDenied")}
		_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "PermissionDenied")
	})
}

// gcpAtCapKeys builds a full (cap-sized) key list; disabledIdx < 0 means every key is enabled.
func gcpAtCapKeys(disabledIdx int) []gcpServiceAccountKeyInfo {
	keys := make([]gcpServiceAccountKeyInfo, gcpServiceAccountMaxKeys)
	for i := range keys {
		keys[i] = gcpServiceAccountKeyInfo{
			Name:           "k/KEY" + string(rune('A'+i)),
			ValidAfterTime: "2020-01-01T00:00:00Z",
			Disabled:       i == disabledIdx,
		}
	}
	return keys
}

// TestGCPSA_AtCap_OneDisabled_EvictsOnlyTheDisabledKey (GCP-EVICT-1, a): at the cap with one
// Disabled key, that key is deleted BEFORE the create, the create succeeds, and the only
// other deletions are the post-create cleanup of prior keys; no enabled key is deleted
// before the create.
func TestGCPSA_AtCap_OneDisabled_EvictsOnlyTheDisabledKey(t *testing.T) {
	keys := gcpAtCapKeys(7)
	fake := &fakeGCP{existingK: keys, newName: "k/NEW", newJSON: `{"k":"v"}`}
	v, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.NoError(t, err)
	assert.Equal(t, `{"k":"v"}`, v)
	require.NotEmpty(t, fake.deleted)
	assert.Equal(t, keys[7].Name, fake.deleted[0], "the first (slot-freeing) delete is the disabled key")
	assert.NotEmpty(t, fake.createdAt, "the create happened")
	assert.Len(t, fake.deleted, gcpServiceAccountMaxKeys, "the disabled key once, every other prior key once, after the create")
}

// TestGCPSA_AtCap_AllEnabled_RefusedWithoutDeleting (GCP-EVICT-1, b): at the cap with every
// key enabled the rotation is refused with an explicit error; nothing is deleted or created.
func TestGCPSA_AtCap_AllEnabled_RefusedWithoutDeleting(t *testing.T) {
	fake := &fakeGCP{existingK: gcpAtCapKeys(-1), newName: "k/NEW", newJSON: `{"k":"v"}`}
	v, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no disabled key")
	var partial *PartialRotationError
	assert.False(t, errors.As(err, &partial), "a refusal is a plain, retryable error: no new key exists to store")
	assert.Empty(t, v)
	assert.Empty(t, fake.deleted, "no key may be deleted when none is disabled")
	assert.Empty(t, fake.createdAt, "nothing may be created")
}

// TestGCPSA_AtCap_EmptyNames_NeverDeletesEmptyName (GCP-EVICT-1, c): at the cap, a list whose
// keys carry no name (or whose only disabled key has no name) must not reach DeleteKey("").
func TestGCPSA_AtCap_EmptyNames_NeverDeletesEmptyName(t *testing.T) {
	cases := map[string]func() []gcpServiceAccountKeyInfo{
		"all nameless": func() []gcpServiceAccountKeyInfo {
			k := gcpAtCapKeys(-1)
			for i := range k {
				k[i].Name = ""
			}
			return k
		},
		"nameless disabled, named enabled": func() []gcpServiceAccountKeyInfo {
			k := gcpAtCapKeys(3)
			k[3].Name = ""
			return k
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeGCP{existingK: mk(), newName: "k/NEW", newJSON: `{"k":"v"}`}
			_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), "svc-app@p.iam.gserviceaccount.com")
			require.Error(t, err)
			assert.NotContains(t, fake.deleted, "", "DeleteKey must never be called with an empty name")
			assert.Empty(t, fake.deleted, "nothing may be evicted")
			assert.Empty(t, fake.createdAt)
		})
	}
}
