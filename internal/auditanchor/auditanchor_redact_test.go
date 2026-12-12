package auditanchor_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// AUDIT-EXPORT-WRAP-1 item 3: a published anchor names the provider as
// scheme://host only, also when it is handed a checkpoint anchored before
// #3762 whose row holds the full TSA URL with userinfo, a path and a query
// token (export-checkpoint redacts the same way, #5310). Publication reaches
// no such row today; this pins the boundary for a path that would.
func TestPublishAuditAnchor_LegacyProviderRedacted(t *testing.T) {
	dir := auditanchor.New(t.TempDir())
	a := ports.AuditAnchor{ChainedEvents: 3, HeadID: 3, HeadHash: "ab", KeyVersion: "v1",
		Signature: "0123456789abcdef", AnchorToken: []byte("tok"),
		AnchorProvider: "rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken"}
	path, err := dir.PublishAuditAnchor(t.Context(), a)
	require.NoError(t, err)
	out, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	require.NoError(t, err)
	require.Contains(t, string(out), `"anchor_provider": "rfc3161:https://tsa.example"`)
	for _, s := range []string{"tsauser", "tsapass", "tsatoken", "tsa.example/x"} {
		require.NotContains(t, string(out), s)
	}

	// The same unredacted anchor is found as published, and publishing it
	// again is the idempotent retry, not a conflict with the redacted file.
	ok, err := dir.AnchorPublished(t.Context(), a)
	require.NoError(t, err)
	require.True(t, ok)
	again, err := dir.PublishAuditAnchor(t.Context(), a)
	require.NoError(t, err)
	require.Equal(t, path, again)
}
