package auditverify_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// #5310: verify-audit reports the stored anchor provider as scheme://host only,
// also for a checkpoint anchored before #3762 whose row holds the full TSA URL
// with userinfo, a path and a query token.
func TestVerify_AnchorProviderReportedRedacted(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.plainChain()
		e.exec("UPDATE audit_checkpoints SET anchor_token = ?, anchor_provider = ?",
			[]byte("tok"), "rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken")
		r := e.verify(nil, nil)
		require.True(t, r.Anchor.Present)
		require.Equal(t, "rfc3161:https://tsa.example", r.Anchor.Provider)
	})
}
