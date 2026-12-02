package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	csaml "github.com/crewjam/saml"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

const (
	xswIDPEntityID     = "https://idp.example/entity"
	xswSPEntityID      = "https://keyorix.internal/saml/corp/metadata"
	xswACSURL          = "https://keyorix.internal/auth/saml/corp/acs"
	xswOriginalSubject = "user@corp.example"
	xswEvilSubject     = "xsw-attacker@evil.example" // must differ from xswOriginalSubject
)

// xswShapeViolation is the independent accept-direction shape reference. It counts
// elements with encoding/xml (namespace-blind on purpose, so a foreign-namespace
// Assertion is reported as an extra one) and returns a description of the first way
// x departs from "one root holding exactly one Assertion with one Subject, one
// Conditions and one NameID that has no child elements, and no EncryptedAssertion",
// or "" when x has that shape. Comments and character data are not counted.
func xswShapeViolation(x string) string {
	counts := map[string]int{}
	var stack []string
	roots, nameIDChildren := 0, 0
	dec := xml.NewDecoder(strings.NewReader(x))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			if len(stack) == 0 {
				roots++
			} else if stack[len(stack)-1] == "NameID" {
				nameIDChildren++
			}
			stack = append(stack, e.Name.Local)
			counts[e.Name.Local]++
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if roots != 1 || counts["Assertion"] != 1 || counts["Subject"] != 1 || counts["Conditions"] != 1 ||
		counts["NameID"] != 1 || counts["EncryptedAssertion"] != 0 || nameIDChildren != 0 {
		return fmt.Sprintf("roots=%d Assertion=%d Subject=%d Conditions=%d NameID=%d NameIDChildren=%d EncryptedAssertion=%d",
			roots, counts["Assertion"], counts["Subject"], counts["Conditions"], counts["NameID"], nameIDChildren, counts["EncryptedAssertion"])
	}
	return ""
}

// newXSWFixture builds the provider and a genuinely signed response for it.
func newXSWFixture(tb testing.TB) (*Provider, []byte) {
	tb.Helper()

	// --- signed IdP fixture: cert embedded in metadata == key used to sign ---
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "xsw-idp-signing"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		tb.Fatal(err)
	}
	idpCert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	idpMD := []byte(fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data><X509Certificate>%s</X509Certificate></X509Data>
      </KeyInfo>
    </KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>`, xswIDPEntityID, base64.StdEncoding.EncodeToString(der)))

	p, err := NewProvider(Config{
		Name: "corp", IDPMetadataXML: idpMD, SPEntityID: xswSPEntityID, ACSURL: xswACSURL,
		AllowIDPInitiated: true, EmailAttr: "mail", NameAttr: "cn", GroupsAttr: "eduPersonAffiliation",
	})
	if err != nil {
		tb.Fatal(err)
	}

	idpMetadataURL, err := url.Parse(xswIDPEntityID)
	if err != nil {
		tb.Fatal(err)
	}
	idp := &csaml.IdentityProvider{Key: priv, Certificate: idpCert, MetadataURL: *idpMetadataURL}
	spMetadata := p.sp.Metadata()
	var acsEndpoint *csaml.IndexedEndpoint
	var spssoDescriptor *csaml.SPSSODescriptor
	for i := range spMetadata.SPSSODescriptors {
		d := spMetadata.SPSSODescriptors[i]
		for j := range d.AssertionConsumerServices {
			ep := d.AssertionConsumerServices[j]
			if ep.Binding == csaml.HTTPPostBinding {
				acsEndpoint = &ep
				spssoDescriptor = &d
				break
			}
		}
		if acsEndpoint != nil {
			break
		}
	}
	if acsEndpoint == nil {
		tb.Fatal("SP metadata advertises no HTTP-POST ACS endpoint")
	}
	idpReq := &csaml.IdpAuthnRequest{
		IDP: idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "https://idp.example/sso", nil),
		RelayState: "return-here", ServiceProviderMetadata: spMetadata,
		SPSSODescriptor: spssoDescriptor, ACSEndpoint: acsEndpoint, Now: time.Now(),
	}
	session := &csaml.Session{
		ID: "sess-1", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour),
		NameID: xswOriginalSubject, UserEmail: xswOriginalSubject, UserCommonName: "User Corp",
		Groups: []string{"admins"},
	}
	if err := (csaml.DefaultAssertionMaker{}).MakeAssertion(idpReq, session); err != nil {
		tb.Fatal(err)
	}
	form, err := idpReq.PostBinding()
	if err != nil {
		tb.Fatal(err)
	}
	signedXML, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	if err != nil {
		tb.Fatal(err)
	}
	return p, signedXML
}

// FuzzParseResponseXSW is the structure-aware XML-signature-wrapping (XSW)
// differential for Provider.ParseResponse. FuzzParseResponse fuzzes raw bytes and
// asserts a byte-level bypass invariant; that found the trailing-epilogue variant,
// but XSW is a FAMILY (assertion wrapping, sibling injection, comment-truncation
// via C14N, duplicate IDs). This harness starts from a genuinely signed response
// and applies fuzz-directed STRUCTURAL mutations to it, then asserts the one
// property that must hold across every variant:
//
//	ParseResponse either rejects (error), or returns EXACTLY the signed identity.
//
// Any success whose Subject differs from the signed NameID is an XSW bypass — an
// injected/duplicated assertion was trusted, or a comment split the NameID so a
// different identity was read out of a still-valid signature. The signed subject
// is the only legitimate success, so this has no false positives: a mutation that
// crewjam correctly rejects errors out (fine), and one it correctly ignores still
// yields the signed subject (fine).
//
// A response that verified must also pass xswShapeViolation (TestXSWShapeReference
// proves that reference can fail). The structural seeds are rejected by the library
// or the production walk before that reference runs, so they are regression seeds
// for the reject direction only; only the comment seeds reach the reference.
func FuzzParseResponseXSW(f *testing.F) {
	p, signedXML := newXSWFixture(f)
	nameIDOff := strings.Index(string(signedXML), xswOriginalSubject)
	if nameIDOff < 0 {
		f.Fatalf("signed response does not contain the subject %q", xswOriginalSubject)
	}

	// An unsigned attacker assertion asserting a different identity — the payload a
	// wrapping/injection variant tries to get the SP to read instead of the signed one.
	evilAssertion := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" ID="_evil" IssueInstant="2024-01-01T00:00:00Z"><saml:Issuer>` + xswIDPEntityID + `</saml:Issuer><saml:Subject><saml:NameID>` + xswEvilSubject + `</saml:NameID></saml:Subject><saml:Conditions NotBefore="2024-01-01T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z"/><saml:AuthnStatement AuthnInstant="2024-01-01T00:00:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`

	f.Add(uint8(0), uint16(0), []byte(""))
	f.Add(uint8(0), uint16(len(signedXML)/2), []byte("x"))                       // comment mid-document
	f.Add(uint8(2), uint16(len(signedXML)-len("</samlp:Response>")), []byte("")) // evil assertion near end
	f.Add(uint8(1), uint16(0), []byte("<x/>"))
	// Structural-injection seeds: a foreign-namespace Assertion/Subject/NameID, a
	// NameID child, and a second Assertion injected directly under the Response.
	f.Add(uint8(1), uint16(len(signedXML)-len("</samlp:Response>")), []byte(`<a:Assertion xmlns:a="urn:x:other"><a:Subject><a:NameID>evil</a:NameID></a:Subject></a:Assertion>`))
	f.Add(uint8(1), uint16(len(signedXML)-len("</samlp:Response>")), []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject><saml:NameID>evil</saml:NameID></saml:Subject><saml:Conditions/></saml:Assertion>`))
	f.Add(uint8(1), uint16(len(signedXML)-len("</samlp:Response>")), []byte(`<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`))
	f.Add(uint8(1), uint16(len(signedXML)), []byte(`<second/>`))
	f.Add(uint8(0), uint16(nameIDOff+4), []byte("x"))    // comment inside NameID
	f.Add(uint8(1), uint16(nameIDOff+4), []byte("<x/>")) // element inside NameID

	f.Fuzz(func(t *testing.T, op uint8, off uint16, blob []byte) {
		x := string(signedXML)
		o := int(off) % (len(x) + 1)
		switch op % 3 {
		case 0:
			// Comment splice — exercises C14N comment handling / comment-truncation:
			// a comment placed inside the signed NameID leaves the signature valid
			// (exclusive-C14N strips comments) but can split the text a naive reader sees.
			x = x[:o] + "<!--" + strings.ReplaceAll(string(blob), "--", "") + "-->" + x[o:]
		case 1:
			x = x[:o] + string(blob) + x[o:] // raw structural injection
		case 2:
			x = x[:o] + evilAssertion + x[o:] // wrapped / sibling evil assertion
		}

		body := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(x))}}.Encode()
		req := httptest.NewRequest(http.MethodPost, xswACSURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := req.ParseForm(); err != nil {
			return
		}

		var info *AssertionInfo
		var perr error
		fuzzutil.Guard(t.Fatalf, "saml.ParseResponse.XSW", func() {
			info, perr = p.ParseResponse(req, nil)
		})
		if perr != nil {
			return // correctly rejected — the safe outcome for a tampered response
		}
		if info == nil {
			t.Fatalf("ParseResponse returned nil error but nil AssertionInfo (op=%d off=%d)", op, off)
		}
		// Independent accept-direction shape reference: a response that verified must
		// still have exactly the one signed shape, however the mutation spelled it. The
		// production strict-shape walk is defence in depth the subject check alone
		// cannot see (the library returns the signed assertion regardless).
		if v := xswShapeViolation(x); v != "" {
			t.Fatalf("SAML XSW SHAPE BYPASS: verified response has %s (op=%d off=%d)", v, op, off)
		}
		if info.Subject != xswOriginalSubject {
			t.Fatalf("SAML XSW BYPASS: mutated response verified with subject %q, but only the signed subject %q may verify (op=%d off=%d)", info.Subject, xswOriginalSubject, op, off)
		}
	})
}

// TestXSWShapeReference calibrates the accept-direction reference both ways: the
// genuinely signed response (and comment-only variants, which the fuzz target accepts)
// must have no violation, and every injected shape the reference exists to catch must
// have one. The injected shapes are not reachable through ParseResponse (it rejects
// them first), so this is the only place the reference is seen to fail.
func TestXSWShapeReference(t *testing.T) {
	_, signed := newXSWFixture(t)
	x := string(signed)
	closeTag := "</samlp:Response>"
	end := strings.LastIndex(x, closeTag)
	if end < 0 {
		t.Fatalf("signed response has no %s", closeTag)
	}
	nameID := strings.Index(x, xswOriginalSubject)
	if nameID < 0 {
		t.Fatalf("signed response does not contain %q", xswOriginalSubject)
	}

	if v := xswShapeViolation(x); v != "" {
		t.Fatalf("signed response reported as a shape violation: %s", v)
	}
	for name, ok := range map[string]string{
		"comment at start":   "<!--x-->" + x,
		"comment in NameID":  x[:nameID+4] + "<!--x-->" + x[nameID+4:],
		"comment before end": x[:end] + "<!--x-->" + x[end:],
	} {
		if v := xswShapeViolation(ok); v != "" {
			t.Errorf("%s: comment-only variant reported as a shape violation: %s", name, v)
		}
	}

	for name, bad := range map[string]string{
		"foreign-namespace Assertion": x[:end] + `<a:Assertion xmlns:a="urn:x:other"><a:Subject><a:NameID>evil</a:NameID></a:Subject></a:Assertion>` + x[end:],
		"second saml:Assertion":       x[:end] + `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject><saml:NameID>evil</saml:NameID></saml:Subject><saml:Conditions/></saml:Assertion>` + x[end:],
		"EncryptedAssertion":          x[:end] + `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>` + x[end:],
		"second root":                 x + `<second/>`,
		"element inside NameID":       x[:nameID+4] + `<x/>` + x[nameID+4:],
		"second NameID":               x[:end] + `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">evil</saml:NameID>` + x[end:],
		"second Subject":              x[:end] + `<saml:Subject xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>` + x[end:],
		"second Conditions":           x[:end] + `<saml:Conditions xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>` + x[end:],
	} {
		if v := xswShapeViolation(bad); v == "" {
			t.Errorf("%s: shape reference accepted an injected shape", name)
		}
	}
}
