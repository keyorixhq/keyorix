package saml

// attribute_limit_test.go: an attribute flood (GHSA-pgvj-73fp-p79g) is refused by the
// response and IdP metadata pre-checks before the library or xrv does any work on the
// document. The work is counted in heap allocations, not wall time, so the result does
// not depend on the machine. attribute_limit_boundary_test.go pins the limits themselves.

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// shapeRespOpen is the root start tag the response bodies below share: 5 attributes,
// 2 of them namespace declarations.
const shapeRespOpen = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-12-31T00:00:00Z"`

// extraAttrs returns n attributes made by f from a distinct name suffix each.
func extraAttrs(n int, f func(i string) string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(f(strconv.Itoa(i)))
	}
	return b.String()
}

func plainAttr(i string) string { return ` a` + i + `=""` }
func nsDecl(i string) string    { return ` xmlns:p` + i + `="urn:p` + i + `"` }

// shapedResponse is a response that passes strictAssertionShape, with rootExtra added to
// the root start tag and assertionExtra to the Assertion start tag.
func shapedResponse(rootExtra, assertionExtra string) string {
	return shapeRespOpen + rootExtra + `><saml:Assertion ID="_a" Version="2.0" IssueInstant="2026-12-31T00:00:00Z"` + assertionExtra +
		`><saml:Issuer>https://idp.example/</saml:Issuer><saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject><saml:Conditions/></saml:Assertion></samlp:Response>`
}

func postedResponse(t *testing.T, doc string) []byte {
	t.Helper()
	return []byte(base64.StdEncoding.EncodeToString([]byte(doc)))
}

// floodAttributes is far over maxElementAttributes, so that the library's per-attribute
// work, when it is reached, dwarfs log.Printf and the other fixed costs.
const floodAttributes = 20000

// preCheckAllocSlack covers ParseResponse's own fixed cost on a refusal (the log line).
const preCheckAllocSlack = 200

// TestParseResponse_AttributeFloodRefusedBeforeLibrary: a response with a flood of
// attributes on one element costs ParseResponse no more allocations than its two
// pre-checks alone, so the library never parses it. Without the limit the library
// parses it and the count grows by the library's per-attribute work.
func TestParseResponse_AttributeFloodRefusedBeforeLibrary(t *testing.T) {
	p := testProvider(t)
	for _, tc := range []struct{ name, doc string }{
		{"root", shapedResponse(extraAttrs(floodAttributes, plainAttr), "")},
		{"Assertion", shapedResponse("", extraAttrs(floodAttributes, plainAttr))},
		{"declarations", shapedResponse(extraAttrs(floodAttributes, nsDecl), "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := postSAMLResponse(t, "https://sp.example/acs", string(postedResponse(t, tc.doc)))
			preChecks := testing.AllocsPerRun(1, func() {
				_ = validatePostedResponseHasNoEpilogue(r)
				_, _ = strictAssertionShape(r)
			})
			var err error
			total := testing.AllocsPerRun(1, func() { _, err = p.ParseResponse(r, []string{"req-id"}) })
			require.ErrorIs(t, err, errInvalidSAMLResponse)
			require.LessOrEqualf(t, total, preChecks+preCheckAllocSlack,
				"ParseResponse allocated %.0f times, its pre-checks alone %.0f: the library parsed the attribute flood", total, preChecks)
		})
	}
}

// TestParseIDPMetadata_AttributeFloodRefusedBeforeXRV: the same for IdP metadata.
// parseIDPMetadata's first step, validateMetadataStructure, refuses an element over the
// limit, so xrv.Validate and xml.Unmarshal never run on it.
func TestParseIDPMetadata_AttributeFloodRefusedBeforeXRV(t *testing.T) {
	md := string(idpMetadata(t))
	i := strings.Index(md, "<EntityDescriptor")
	require.GreaterOrEqual(t, i, 0)
	i += len("<EntityDescriptor")
	withAttrs := func(n int, f func(string) string) []byte { return []byte(md[:i] + extraAttrs(n, f) + md[i:]) }

	var err error
	for _, tc := range []struct {
		name string
		f    func(string) string
	}{{"attributes", plainAttr}, {"declarations", nsDecl}} {
		t.Run(tc.name, func(t *testing.T) {
			doc := withAttrs(floodAttributes, tc.f)
			structure := testing.AllocsPerRun(1, func() { _ = validateMetadataStructure(doc) })
			total := testing.AllocsPerRun(1, func() { _, err = parseIDPMetadata(doc) })
			require.LessOrEqualf(t, total, structure+preCheckAllocSlack,
				"parseIDPMetadata allocated %.0f times, its structure check alone %.0f: xrv or Unmarshal parsed the attribute flood", total, structure)
			require.Error(t, err)
		})
	}
}
