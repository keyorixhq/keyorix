package localca

import (
	"testing"
	"time"
)

// TestReissueIssuer_NewIssuerSameRootAndWipes: a root opened from its export
// signs a new issuer for its own names that VerifyIssuer accepts and that
// issues valid leaves; the root key is wiped afterwards, and also when the
// names do not match the root (refused, nothing signed).
func TestReissueIssuer_NewIssuerSameRootAndWipes(t *testing.T) {
	r := newTestRoot(t, labNames)
	blob, err := r.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	o := VerifyOptions{Names: labNames, Now: func() time.Time { return testNow }}

	opened, err := OpenRootKeyExport(blob, []byte(testPass), r.certDER)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := ReissueIssuer(opened, o)
	if err != nil {
		t.Fatal(err)
	}
	if !opened.Zeroed() {
		t.Fatal("the root key must be wiped after the issuer is signed")
	}
	if err := VerifyIssuer(iss.CertDER(), r.certDER, o); err != nil {
		t.Fatalf("the new issuer does not verify under the same root: %v", err)
	}
	if _, err := iss.IssueLeaf(LeafParams{Clock: o.Now}); err != nil {
		t.Fatalf("the new issuer cannot issue: %v", err)
	}

	opened, err = OpenRootKeyExport(blob, []byte(testPass), r.certDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReissueIssuer(opened, VerifyOptions{Names: []string{"other.example"}, Now: o.Now}); err == nil {
		t.Fatal("an issuer for names the root does not permit must be refused")
	}
	if !opened.Zeroed() {
		t.Fatal("the root key must be wiped after a refused re-issue too")
	}
}
