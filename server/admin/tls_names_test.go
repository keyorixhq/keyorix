package admin

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestAdminTLSNames_Refusals: an empty result, a name the validator refuses,
// a duplicate, an unknown name, no --confirm, the wrong operator and an audit
// outage on add all leave the config file, the CA rows and the audit chain as
// they were.
func TestAdminTLSNames_Refusals(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	cfgBefore, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	run := func(add bool, args ...string) error {
		_, err := runTLS(t, func(c *cobra.Command, _ []string) error { return runAdminTLSNames(c, args, add) })
		return err
	}

	require.ErrorIs(t, run(true, "keyorix2.lab.example"), errTLSNotConfirmed)
	namesConfirm = true
	for _, c := range []struct {
		add  bool
		args []string
		want string
	}{
		{false, []string{"keyorix.lab.example", "10.20.0.5"}, "empty"},
		{true, []string{"*.lab.example"}, "wildcard"},
		{true, []string{"keyorix.lab.example"}, "already in"},
		{false, []string{"other.example"}, "not in server.certificates.names"},
		{true, []string{"bad name!"}, ""},
	} {
		err := run(c.add, c.args...)
		require.Error(t, err, "%v", c.args)
		require.Contains(t, err.Error(), "nothing was changed")
		require.Contains(t, err.Error(), c.want)
	}

	t.Setenv("KEYORIX_MASTER_PASSWORD", "not-the-master-passphrase")
	require.ErrorContains(t, run(true, "keyorix2.lab.example"), "could not be unlocked")
	t.Setenv("KEYORIX_MASTER_PASSWORD", tlsTestMaster)

	namesExportPath = filepath.Join(in.usb, "root2.key")
	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	require.ErrorIs(t, run(true, "keyorix2.lab.example"), errAuditBeforeAction)

	in.requireUnchanged(t, before, namesExportPath)
	cfgAfter, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, cfgBefore, cfgAfter, "a refused names change rewrote the config")
}

// TestAdminTLSNames_PrivateCAStagesThenActivationWritesNames: under private-ca
// a new name needs a new CA, so names add stages one for the new list and the
// config keeps the old names (the server keeps starting); activation writes the
// new names and the next start serves a certificate for them.
func TestAdminTLSNames_PrivateCAStagesThenActivationWritesNames(t *testing.T) {
	in := newTLSInstall(t)
	namesConfirm, namesExportPath = true, filepath.Join(in.usb, "root2.key")
	out, err := runTLS(t, func(c *cobra.Command, _ []string) error {
		return runAdminTLSNames(c, []string{"keyorix2.lab.example"}, true)
	})
	require.NoError(t, err, out)
	pen := in.rows(t)[privateca.PendingID]
	require.Contains(t, pen.Names, "keyorix2.lab.example")
	require.Equal(t, []string{"keyorix.lab.example", "10.20.0.5"}, in.cfgNames(t), "the config must keep the served CA's names until activation")
	require.Equal(t, []string{eventTLSNamesChanged}, in.tlsEvents(t))
	o, err := in.serverStart(t)
	require.NoError(t, err, "a staged names change must not stop the server from starting")
	require.Len(t, o.PublishedDER, 2)

	rotateCAConfirm, rotateCAActivate = true, true
	out, err = runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err, out)
	require.Equal(t, []string{"keyorix.lab.example", "keyorix2.lab.example", "10.20.0.5"}, in.cfgNames(t))
	o, err = in.serverStart(t)
	require.NoError(t, err)
	leaf, err := o.Source.GetCertificate(nil)
	require.NoError(t, err)
	require.NoError(t, leaf.Leaf.VerifyHostname("keyorix2.lab.example"))
}

// writeBYOPair writes an organisation-style chain for names (leaf+issuer, its
// key, and the root as the CA bundle) into dir.
func writeBYOPair(t *testing.T, dir string, names ...string) (certFile, keyFile, bundle string) {
	t.Helper()
	ca, err := localca.CreateCA(localca.CAParams{Names: names, Mode: localca.RootKeyDiscard})
	require.NoError(t, err)
	leaf, err := ca.Issuer.IssueLeaf(localca.LeafParams{})
	require.NoError(t, err)
	var chain []byte
	for _, der := range leaf.ChainDER()[:2] {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	tc := leaf.TLSCertificate()
	keyDER, err := x509.MarshalPKCS8PrivateKey(tc.PrivateKey)
	require.NoError(t, err)
	certFile, keyFile, bundle = filepath.Join(dir, "byo.crt"), filepath.Join(dir, "byo.key"), filepath.Join(dir, "org-ca.pem")
	require.NoError(t, os.WriteFile(certFile, chain, 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	require.NoError(t, os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.RootCertDER}), 0o600))
	return certFile, keyFile, bundle
}

// TestAdminTLSNames_BYOMustCoverTheNewNames: under byo a name the current
// certificate does not carry is refused (the server would not start); a
// removal it still covers is written.
func TestAdminTLSNames_BYOMustCoverTheNewNames(t *testing.T) {
	var cert, key, bundle string
	in := newTLSBase(t, func(in *tlsInstall) string {
		cert, key, bundle = writeBYOPair(t, in.dir, "keyorix.lab.example", "10.20.0.5")
		return "    source: byo\n    names:\n      - keyorix.lab.example\n      - 10.20.0.5\n    byo:\n      cert_file: " + cert +
			"\n      key_file: " + key + "\n      ca_bundle_file: " + bundle + "\n"
	}, "    tls:\n      enabled: true\n")
	namesConfirm = true
	_, err := runTLS(t, func(c *cobra.Command, _ []string) error { return runAdminTLSNames(c, []string{"other.example"}, true) })
	require.Error(t, err)
	require.Contains(t, err.Error(), "Replace the certificate first")
	require.Empty(t, in.tlsEvents(t))

	out, err := runTLS(t, func(c *cobra.Command, _ []string) error { return runAdminTLSNames(c, []string{"10.20.0.5"}, false) })
	require.NoError(t, err, out)
	require.Equal(t, []string{"keyorix.lab.example"}, in.cfgNames(t))
	require.Equal(t, []string{eventTLSNamesChanged}, in.tlsEvents(t))
}

// TestAdminTLSNames_ProxyRemoveIsOwedAddIsFailClosed: removing a name only
// narrows, so it is written during an audit outage and the command says the
// record is owed; adding one is refused with the config unchanged.
func TestAdminTLSNames_ProxyRemoveIsOwedAddIsFailClosed(t *testing.T) {
	in := newTLSBase(t, func(*tlsInstall) string {
		return "    source: proxy\n    names:\n      - keyorix.lab.example\n      - kx.lab.example\n"
	}, "    trusted_proxies:\n      - 10.0.0.1\n")
	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	namesConfirm = true

	cfgBefore, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	_, err = runTLS(t, func(c *cobra.Command, _ []string) error {
		return runAdminTLSNames(c, []string{"new.lab.example"}, true)
	})
	require.ErrorIs(t, err, errAuditBeforeAction)
	cfgAfter, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, cfgBefore, cfgAfter)

	_, err = runTLS(t, func(c *cobra.Command, _ []string) error {
		return runAdminTLSNames(c, []string{"kx.lab.example"}, false)
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "owed")
	require.Equal(t, []string{"keyorix.lab.example"}, in.cfgNames(t))
}
