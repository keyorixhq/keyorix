package admin

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// serveFirstAuditTick does to cfg's database what a keyed server does when it
// starts: the immediate first audit tick (AuditCheckpointFirstTickDelay is 0
// without a checkpoint), which signs the trail it finds (verification state row
// and its in-chain marker, plus a checkpoint and high-water mark once events
// exist). A fixture built only through admin commands never ran it, and since
// FIX-AUDIT-VERIFY-1 verify-audit with the key reads such a trail as
// INDETERMINATE (no_signed_trace), not VALID. The key is derived as the
// restore's automatic verify-audit derives it (KEYORIX_MASTER_PASSWORD).
//
// The tick runs after the admin.init event a real install records, so its
// checkpoint pins a head: a checkpoint signed on an empty trail pins nothing
// and is not a signed trace (#5385).
func serveFirstAuditTick(t testing.TB, cfg *config.Config) {
	t.Helper()
	serveFirstAuditTickWith(t, cfg, passphraseFrom(crypto.PassphraseSource{}))
}

// serveFirstAuditTickWith is serveFirstAuditTick with an explicit passphrase
// source. It releases the key lock and the database before it returns.
func serveFirstAuditTickWith(t testing.TB, cfg *config.Config, passphrase masterPassphrase) {
	t.Helper()
	key, keyID, err := deriveCheckpointKeyWith(cfg, passphrase)
	require.NoError(t, err, "test bug: the fixture has no checkpoint key to sign its trail with")
	defer crypto.WipeBytes(key)
	require.NoError(t, auditAdminAction(cfg, "admin.init", "ran `keyorix-server admin init` (test fixture)"))

	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	defer closeStorage(st)
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(key, keyID)
	c.SetAuditIncrementalVerification(time.Hour, core.DefaultAuditFullVerificationSegments)
	_, err = c.RunAuditVerificationTick(t.Context())
	require.NoError(t, err)
}

// restoredWithoutSignedTrace is the restore's verify-audit line (run on the
// loaded archive before install, so without the restore's own event) for n
// audit events and nothing signed: an archive of a database no keyed server
// ever served (the frozen testdata archives were made by admin code only). Exact verdict and count, so it is
// not a looser "VALID or INDETERMINATE".
func restoredWithoutSignedTrace(n int) string {
	return fmt.Sprintf("verify-audit on the restored database: INDETERMINATE (the checkpoint key was supplied, "+
		"but nothing signed in this database authenticates the %d audit event(s) it holds", n)
}
