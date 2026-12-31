package saml

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	csaml "github.com/crewjam/saml"
	xrv "github.com/mattermost/xml-roundtrip-validator"
)

// TestXMLPrefixRebindRefusedAtACS is the reachability half of finding
// LF1-XRV-xml-prefix-rebind (internal/libconformance/xrv_findings_test.go): a document
// that rebinds the reserved xml prefix (xmlns:xml="urn:evil"), which encoding/xml and
// etree resolve differently, or that undeclares a prefix (xmlns:q=""), the second
// member of LF1-XRV-ns-ill-formed.
//
// Up to crewjam/saml v0.6.3 such a document passed the library's own
// internal/xmlroundtrip, which ParseXMLResponse runs on the POSTed SAMLResponse at the
// unauthenticated ACS before etree parsing and signature verification. Since v0.6.4 it
// is refused there as "invalid xml" (xmlroundtrip.ErrReservedNamespace). This test pins
// the refusal: it goes red if the library accepts such a declaration again, wherever in
// the document it appears.
//
// mattermost/xml-roundtrip-validator, which parseIDPMetadata runs on the
// operator-supplied IdP metadata (read afterwards by xml.Unmarshal only, so never by
// two readers), still accepts the rebind; the last check records that, so this test
// also goes red when it changes and the invariant's wording can follow.
//
// What this does NOT verify: that the rebind ever changed what keyorix authenticates.
// FuzzParseResponseXSW is where an end-to-end wrapping attack would show.
func TestXMLPrefixRebindRefusedAtACS(t *testing.T) {
	const respOpen = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r" Version="2.0"`
	cases := []struct{ name, doc string }{
		{"xml prefix rebound on the root", respOpen + ` xmlns:xml="urn:evil"><xml:b/></samlp:Response>`},
		{"xml prefix rebound on a child", respOpen + `><saml:Assertion xmlns:xml="urn:evil"><xml:b/></saml:Assertion></samlp:Response>`},
		{"prefix undeclared", respOpen + `><saml:Assertion><q:x xmlns:q="urn:q"><y xmlns:q=""/></q:x></saml:Assertion></samlp:Response>`},
		{"bare rebind document", `<a xmlns:xml="urn:evil"><xml:b/></a>`},
	}
	sp := csaml.ServiceProvider{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sp.ParseXMLResponse([]byte(tc.doc), nil, url.URL{})
			ire, ok := errors.AsType[*csaml.InvalidResponseError](err)
			if !ok {
				t.Fatalf("ParseXMLResponse error %v is not an InvalidResponseError", err)
			}
			if msg := ire.PrivateErr.Error(); !strings.HasPrefix(msg, "invalid xml") || !strings.Contains(msg, "reserved namespace") {
				t.Fatalf("the library's round-trip validator does not refuse the declaration: %s", msg)
			}
		})
	}
	// Calibration: the same response without the ill-formed declaration gets past the
	// validator (and fails later, for other reasons), so the refusal above is the
	// declaration's doing.
	_, err := sp.ParseXMLResponse([]byte(respOpen+`><saml:Assertion><b/></saml:Assertion></samlp:Response>`), nil, url.URL{})
	if ire, ok := errors.AsType[*csaml.InvalidResponseError](err); !ok || strings.HasPrefix(ire.PrivateErr.Error(), "invalid xml") {
		t.Fatalf("calibration: a well-formed response failed as invalid xml: %v", err)
	}
	if err := xrv.Validate(strings.NewReader(`<a xmlns:xml="urn:evil"><xml:b/></a>`)); err != nil {
		t.Fatalf("mattermost xrv now rejects the rebind (%v): update INV-LIBCONF-xml-readers-agree-after-roundtrip-validation", err)
	}
}
