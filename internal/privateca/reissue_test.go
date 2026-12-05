package privateca

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/localca"
)

// TestReissue_KeepsRootReplacesIssuer: the root key export re-creates the
// issuer; the root fingerprint is unchanged and the server starts on it. A
// wrong passphrase or another root's export is refused with nothing changed.
func TestReissue_KeepsRootReplacesIssuer(t *testing.T) {
	e := newEnv(t)
	cfg, export := testCfg(t)
	o1, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(export)
	before := *e.store.rows[ActiveID]

	if _, err := PlanReissue(context.Background(), e.rdeps(), blob, localca.Secret("a wrong passphrase 99")); !localca.IsProblem(err, localca.ProblemPassphraseWrong) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	other, _ := testCfg(t)
	e2 := newEnv(t)
	if _, err := Open(context.Background(), other, e2.deps()); err != nil {
		t.Fatal(err)
	}
	otherBlob, _ := os.ReadFile(other.Server.Certificates.PrivateCA.RootKeyExportPath)
	if _, err := PlanReissue(context.Background(), e.rdeps(), otherBlob, localca.Secret(testPassphrase)); !localca.IsProblem(err, localca.ProblemRootKeyMismatch) {
		t.Fatalf("another root's export: %v", err)
	}
	if !bytes.Equal(e.store.rows[ActiveID].IssuerCertDER, before.IssuerCertDER) {
		t.Fatal("a refused reissue changed the issuer")
	}

	pl, err := PlanReissue(context.Background(), e.rdeps(), blob, localca.Secret(testPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	got := e.store.rows[ActiveID]
	if !bytes.Equal(got.RootCertDER, before.RootCertDER) || bytes.Equal(got.IssuerCertDER, before.IssuerCertDER) || bytes.Equal(got.IssuerKeySealed, before.IssuerKeySealed) {
		t.Fatal("reissue must keep the root and replace the issuer certificate and key")
	}
	o2, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatalf("the server must start on the re-issued issuer: %v", err)
	}
	if o2.Status.RootFingerprint != o1.Status.RootFingerprint || o2.Status.IssuerFingerprint == o1.Status.IssuerFingerprint {
		t.Fatalf("root %s->%s issuer %s->%s", o1.Status.RootFingerprint, o2.Status.RootFingerprint, o1.Status.IssuerFingerprint, o2.Status.IssuerFingerprint)
	}
}
