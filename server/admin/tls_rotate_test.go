package admin

import (
	"bytes"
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

// requireUnchanged asserts the CA rows, the tls.* audit events and the new
// export path are exactly as before a refused command.
func (in *tlsInstall) requireUnchanged(t *testing.T, before map[string]string, newExport string) {
	t.Helper()
	got := map[string]string{}
	for id, r := range in.rows(t) {
		got[id] = localca.Fingerprint(r.RootCertDER) + "/" + localca.Fingerprint(r.IssuerCertDER)
	}
	require.Equal(t, before, got, "the CA rows changed")
	require.Empty(t, in.tlsEvents(t), "a refused command wrote a tls.* audit event")
	if newExport != "" {
		require.NoFileExists(t, newExport, "a refused command wrote a root-key export")
	}
}

func (in *tlsInstall) snapshot(t *testing.T) map[string]string {
	out := map[string]string{}
	for id, r := range in.rows(t) {
		out[id] = localca.Fingerprint(r.RootCertDER) + "/" + localca.Fingerprint(r.IssuerCertDER)
	}
	return out
}

// TestAdminTLSRotateCA_WrongOperatorRefused: a host account that runs the
// command without the master passphrase that unlocks the keys is refused at the
// step-up, with nothing changed and nothing audited.
func TestAdminTLSRotateCA_WrongOperatorRefused(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	newExport := filepath.Join(in.usb, "root2.key")
	t.Setenv("KEYORIX_MASTER_PASSWORD", "not-the-master-passphrase")
	rotateCAConfirm, rotateCAExportPath = true, newExport
	_, err := runTLS(t, runAdminTLSRotateCA)
	require.Error(t, err)
	require.Contains(t, err.Error(), "could not be unlocked")
	in.requireUnchanged(t, before, newExport)
}

// TestAdminTLSRotateCA_RefusedWithoutConfirm: no --confirm, nothing opened.
func TestAdminTLSRotateCA_RefusedWithoutConfirm(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	newExport := filepath.Join(in.usb, "root2.key")
	rotateCAExportPath = newExport
	for _, set := range []func(){func() {}, func() { rotateCAActivate = true }, func() { rotateCACompromised, rotateCALockOut = true, true }} {
		set()
		_, err := runTLS(t, runAdminTLSRotateCA)
		require.ErrorIs(t, err, errTLSNotConfirmed)
	}
	in.requireUnchanged(t, before, newExport)
}

// TestAdminTLSRotateCA_AuditOutageChangesNothing: staging widens trust (a new
// root clients will trust), so the record is written first; when it cannot be,
// no row and no export exist afterwards.
func TestAdminTLSRotateCA_AuditOutageChangesNothing(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	newExport := filepath.Join(in.usb, "root2.key")
	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	rotateCAConfirm, rotateCAExportPath = true, newExport
	_, err := runTLS(t, runAdminTLSRotateCA)
	require.ErrorIs(t, err, errAuditBeforeAction)
	in.requireUnchanged(t, before, newExport)
}

// TestAdminTLSRotateCA_OneStepNeedsLockOutFlag: --now and --compromised switch
// to a root no client trusts, so they are refused without --lock-out-clients;
// with it, the CA is replaced and the re-pin command printed.
func TestAdminTLSRotateCA_OneStepNeedsLockOutFlag(t *testing.T) {
	in := newTLSInstall(t)
	before := in.snapshot(t)
	newExport := filepath.Join(in.usb, "root2.key")
	rotateCAConfirm, rotateCAExportPath = true, newExport
	for _, set := range []func(){func() { rotateCANow = true }, func() { rotateCANow, rotateCACompromised = false, true }} {
		set()
		_, err := runTLS(t, runAdminTLSRotateCA)
		require.Error(t, err)
		require.Contains(t, err.Error(), "--lock-out-clients")
	}
	in.requireUnchanged(t, before, newExport)

	old := in.rootFP(t, privateca.ActiveID)
	rotateCALockOut = true
	out, err := runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err, out)
	r2 := in.rootFP(t, privateca.ActiveID)
	require.NotEqual(t, old, r2)
	require.Len(t, in.rows(t), 1)
	require.Equal(t, []string{"tls.ca_rotated"}, in.tlsEvents(t))
	require.Contains(t, out, "keyorix login --server https://keyorix.lab.example:8443 --ca-fingerprint "+r2)
	require.Contains(t, out, "Remove the old root "+old)
	require.FileExists(t, newExport)
}

// TestAdminTLSRotateCA_StageThenActivate is the default journey: staging keeps
// the served CA, publishes both roots and prints the next steps; activation
// switches (the next server start serves the new root), deletes the old row and
// prints the exact `keyorix login --ca-fingerprint` line.
func TestAdminTLSRotateCA_StageThenActivate(t *testing.T) {
	in := newTLSInstall(t)
	r1 := in.rootFP(t, privateca.ActiveID)
	newExport := filepath.Join(in.usb, "root2.key")

	// The current export path is taken: the new root needs a new file.
	rotateCAConfirm = true
	_, err := runTLS(t, runAdminTLSRotateCA)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--root-key-export-path")
	require.Len(t, in.rows(t), 1)

	rotateCAExportPath = newExport
	out, err := runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err, out)
	r2 := in.rootFP(t, privateca.PendingID)
	require.Equal(t, r1, in.rootFP(t, privateca.ActiveID))
	require.Contains(t, out, "no client loses access")
	require.Contains(t, out, "rotate-ca --activate --confirm")
	require.FileExists(t, newExport)
	blob, err := os.ReadFile(newExport)
	require.NoError(t, err)
	require.NoError(t, localca.VerifyRootKeyExport(blob, []byte(tlsTestRootPass), in.rows(t)[privateca.PendingID].RootCertDER))

	o, err := in.serverStart(t)
	require.NoError(t, err)
	require.Equal(t, r1, o.Status.RootFingerprint, "a staged rotation must not change what the server serves")
	require.Len(t, o.PublishedDER, 2)

	cfg, err := loadConfig()
	require.NoError(t, err)
	var pemOut bytes.Buffer
	c := &cobra.Command{}
	c.SetOut(&pemOut)
	require.NoError(t, printTLSStatus(c, cfg, true))
	var fps []string
	for rest := pemOut.Bytes(); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		fps = append(fps, localca.Fingerprint(b.Bytes))
	}
	require.Equal(t, []string{r1, r2}, fps, "status --ca-pem must publish the current and the next root")

	rotateCAExportPath, rotateCAActivate = "", true
	out, err = runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err, out)
	require.Equal(t, r2, in.rootFP(t, privateca.ActiveID))
	require.Len(t, in.rows(t), 1, "the old CA's row (and issuer key) must be gone")
	require.Contains(t, out, "keyorix login --server https://keyorix.lab.example:8443 --ca-fingerprint "+r2)
	require.Contains(t, out, "Retired root "+r1)
	require.Equal(t, []string{"tls.ca_rotation_staged", "tls.ca_rotated"}, in.tlsEvents(t))

	o, err = in.serverStart(t)
	require.NoError(t, err)
	require.Equal(t, r2, o.Status.RootFingerprint)
	leaf, err := o.Source.GetCertificate(nil)
	require.NoError(t, err)
	require.NoError(t, leaf.Leaf.VerifyHostname("10.20.0.5"))
	require.Equal(t, r2, localca.Fingerprint(leaf.Certificate[2]), "the served chain must end at the new root")
}

// TestAdminTLSRotateCA_CancelIsOwedAudit: cancelling only narrows trust, so it
// is done even during an audit outage; the command then fails and says the
// record is owed.
func TestAdminTLSRotateCA_CancelIsOwedAudit(t *testing.T) {
	in := newTLSInstall(t)
	rotateCAConfirm, rotateCAExportPath = true, filepath.Join(in.usb, "root2.key")
	_, err := runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err)
	require.Contains(t, in.rows(t), privateca.PendingID)

	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, eventTLSCARotationCancelled) })
	rotateCAExportPath, rotateCACancel = "", true
	_, err = runTLS(t, runAdminTLSRotateCA)
	require.Error(t, err)
	require.Contains(t, err.Error(), "owed")
	require.NotContains(t, in.rows(t), privateca.PendingID, "the narrowing change must not wait for the audit write")
}

// TestAdminTLSRotateCA_ExportPathRefusedWhereItDoesNotApply: --activate and
// --cancel create no root, so a --root-key-export-path there is refused rather
// than silently ignored, with nothing changed.
func TestAdminTLSRotateCA_ExportPathRefusedWhereItDoesNotApply(t *testing.T) {
	in := newTLSInstall(t)
	rotateCAConfirm, rotateCAExportPath = true, filepath.Join(in.usb, "root2.key")
	_, err := runTLS(t, runAdminTLSRotateCA)
	require.NoError(t, err)
	before := in.snapshot(t)
	unused := filepath.Join(in.usb, "root3.key")
	for _, set := range []func(){func() { rotateCAActivate = true }, func() { rotateCAActivate, rotateCACancel = false, true }} {
		set()
		rotateCAExportPath = unused
		_, err := runTLS(t, runAdminTLSRotateCA)
		require.Error(t, err)
		require.Contains(t, err.Error(), "--root-key-export-path applies only")
		require.Equal(t, before, in.snapshot(t))
		require.NoFileExists(t, unused)
	}
	require.Equal(t, []string{"tls.ca_rotation_staged"}, in.tlsEvents(t))
}
