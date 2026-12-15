package handlers

import (
	"sort"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/require"
)

// INV-KSYNC-gone-only-on-server-reason (spec half): the SecretNotFound 404 response,
// whose details.reason = "secret_not_found" is the k8s-sync agent's "gone" marker, is
// declared on exactly the operations whose handler sends it (sendSecretNotFound, checked
// by TestSecretNotFound404CarriesReason): getSecret and getSecretByName, and on
// getSecretValueByRef, whose scope gate sends it (TestScopedSecretRefNotFoundCarriesReason
// in server/middleware, INV-KOP-gone-only-on-server-reason). Declaring it on
// any other operation tells generated clients that route can signal "gone" when it never
// does; leaving it off one of the two hides the marker from them. Not verified here: that
// no other handler calls sendSecretNotFound (a code-side property, not a spec one).
func TestSecretNotFoundResponseOnlyOnSecretReads(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("openapi.yaml")
	require.NoError(t, err)

	var got []string
	for _, item := range doc.Paths.Map() {
		for _, op := range item.Operations() {
			if op.Responses == nil {
				continue
			}
			if r := op.Responses.Value("404"); r != nil && r.Ref == "#/components/responses/SecretNotFound" {
				got = append(got, op.OperationID)
			}
		}
	}
	sort.Strings(got)
	require.Equal(t, []string{"getSecret", "getSecretByName", "getSecretValueByRef"}, got)
}
