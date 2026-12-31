package saml

// attribute_limit_boundary_test.go pins maxElementAttributes and maxNamespacesInScope:
// a document at either limit passes the pre-checks, one over it is refused.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStrictAssertionShape_AttributeLimits(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{"attributes on one element at the limit", shapedResponse(extraAttrs(maxElementAttributes-5, plainAttr), ""), ""},
		{"attributes on one element over the limit", shapedResponse(extraAttrs(maxElementAttributes-4, plainAttr), ""), "attributes"},
		{"attributes on a child over the limit", shapedResponse("", extraAttrs(maxElementAttributes-2, plainAttr)), "attributes"},
		// 2 declarations on the root already; the rest split between root and Assertion.
		{"declarations in scope at the limit", shapedResponse(extraAttrs(30, nsDecl), extraAttrs(maxNamespacesInScope-32, func(i string) string { return nsDecl("q" + i) })), ""},
		{"declarations in scope over the limit", shapedResponse(extraAttrs(30, nsDecl), extraAttrs(maxNamespacesInScope-31, func(i string) string { return nsDecl("q" + i) })), "namespace declarations in scope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := postSAMLResponse(t, "https://sp.example/acs", string(postedResponse(t, tc.doc)))
			nameID, err := strictAssertionShape(r)
			if tc.wantErr == "" {
				require.NoError(t, err)
				require.Equal(t, "alice", nameID)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestValidateMetadataStructure_AttributeLimits(t *testing.T) {
	md := string(idpMetadata(t))
	i := strings.Index(md, "<EntityDescriptor")
	require.GreaterOrEqual(t, i, 0)
	i += len("<EntityDescriptor")
	withAttrs := func(n int, f func(string) string) []byte { return []byte(md[:i] + extraAttrs(n, f) + md[i:]) }

	require.ErrorContains(t, validateMetadataStructure(withAttrs(maxElementAttributes+1, plainAttr)), "attributes")
	require.ErrorContains(t, validateMetadataStructure(withAttrs(maxNamespacesInScope+1, nsDecl)), "namespace declarations in scope")
	_, err := parseIDPMetadata(withAttrs(8, plainAttr))
	require.NoError(t, err, "metadata with a handful of extra attributes must still parse")
}
