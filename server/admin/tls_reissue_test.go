package admin

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestAdminTLSReissueIssuer_RefusalsChangeNothing: no --confirm, a root key
// file that fails the key-file rule (group/other readable; owned by another
// account), the wrong operator (no master passphrase that unlocks the keys)
// and an audit outage all refuse with the CA rows, the audit chain and the
// export untouched.
func TestAdminTLSReissueIssuer_RefusalsChangeNothing(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	exportBefore, err := os.ReadFile(in.export)
	require.NoError(t, err)

	reissueRootKey = in.export
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	require.ErrorIs(t, err, errTLSNotConfirmed)
	reissueConfirm = true

	require.NoError(t, os.Chmod(in.export, 0o644))
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	require.Error(t, err)
	require.Contains(t, err.Error(), "too open")
	require.NoError(t, os.Chmod(in.export, 0o600))

	restore := secretenv.OverrideOwnershipForTest(4242, os.Geteuid())
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	restore()
	require.Error(t, err)
	require.Contains(t, err.Error(), "neither the running user")

	t.Setenv("KEYORIX_MASTER_PASSWORD", "not-the-master-passphrase")
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	require.Error(t, err)
	require.Contains(t, err.Error(), "could not be unlocked")
	t.Setenv("KEYORIX_MASTER_PASSWORD", tlsTestMaster)

	t.Setenv(privateca.PassphraseEnv, "a wrong root passphrase")
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	require.True(t, localca.IsProblem(err, localca.ProblemPassphraseWrong), "wrong root passphrase: %v", err)
	t.Setenv(privateca.PassphraseEnv, tlsTestRootPass)

	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	_, err = runTLS(t, runAdminTLSReissueIssuer)
	require.ErrorIs(t, err, errAuditBeforeAction)

	in.requireUnchanged(t, before, "")
	exportAfter, err := os.ReadFile(in.export)
	require.NoError(t, err)
	require.Equal(t, exportBefore, exportAfter, "the root key export must never be rewritten")
}

// TestAdminTLSReissueIssuer_KeepsRoot: the issuer is replaced, the root (and so
// every client's trust) is kept, the next server start issues from the new
// issuer, and nothing printed carries key material.
func TestAdminTLSReissueIssuer_KeepsRoot(t *testing.T) {
	in := newTLSInstall(t)
	r1 := in.rootFP(t, privateca.ActiveID)
	i1 := localca.Fingerprint(in.rows(t)[privateca.ActiveID].IssuerCertDER)
	blob, err := os.ReadFile(in.export)
	require.NoError(t, err)

	reissueConfirm, reissueRootKey = true, in.export
	out, err := runTLS(t, runAdminTLSReissueIssuer)
	require.NoError(t, err, out)
	row := in.rows(t)[privateca.ActiveID]
	i2 := localca.Fingerprint(row.IssuerCertDER)
	require.Equal(t, r1, localca.Fingerprint(row.RootCertDER))
	require.NotEqual(t, i1, i2)
	require.Equal(t, []string{eventTLSIssuerReissued}, in.tlsEvents(t))
	require.Contains(t, out, "Clients keep trusting root "+r1)

	for _, secret := range []string{tlsTestRootPass, tlsTestMaster, "PRIVATE KEY", "ENCRYPTED ROOT KEY", strings.Split(string(blob), "\n")[1]} {
		require.NotContains(t, out, secret, "the command printed key material")
	}

	o, err := in.serverStart(t)
	require.NoError(t, err)
	require.Equal(t, r1, o.Status.RootFingerprint)
	require.Equal(t, i2, o.Status.IssuerFingerprint)
	leaf, err := o.Source.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, i2, localca.Fingerprint(leaf.Certificate[1]), "the next start must issue from the new issuer")
}
