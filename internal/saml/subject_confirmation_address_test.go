package saml

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	csaml "github.com/crewjam/saml"
	"github.com/keyorixhq/keyorix/internal/saml/samltest"
	"github.com/stretchr/testify/require"
)

// TestParseResponse_SubjectConfirmationAddressNotChecked pins NewProvider's
// ClientAddress hook: a signed response whose bearer SubjectConfirmationData Address
// is not the address the ACS request came from still logs in, as it did before
// crewjam/saml v0.6.4 added the check. The calibration at the end shows the library
// refuses the same request without the hook, so the acceptance is the hook's doing.
func TestParseResponse_SubjectConfirmationAddressNotChecked(t *testing.T) {
	const idpEntityID = "https://idp.example/entity"
	const acsURL = "https://keyorix.internal/auth/saml/corp/acs"
	fx, err := samltest.NewIdPFixture(idpEntityID)
	require.NoError(t, err)
	p, err := NewProvider(Config{
		Name: "corp", IDPMetadataXML: fx.MetadataXML,
		SPEntityID: "https://keyorix.internal/saml/corp/metadata", ACSURL: acsURL,
		AllowIDPInitiated: true, GroupsAttr: "eduPersonAffiliation",
	})
	require.NoError(t, err)
	resp, err := samltest.SignedResponse(fx, idpEntityID, p.sp.Metadata(), "user@corp.example", "user@corp.example", "User", nil, "rs")
	require.NoError(t, err)

	// Premise: the IdP fixture writes the address it saw (httptest's 192.0.2.1).
	decoded, err := base64.StdEncoding.DecodeString(resp)
	require.NoError(t, err)
	require.Contains(t, string(decoded), `Address="192.0.2.1"`)

	acsReq := func() *http.Request {
		r := postSAMLResponse(t, acsURL, resp)
		r.RemoteAddr = "198.51.100.7:4444"
		return r
	}

	info, err := p.ParseResponse(acsReq(), nil)
	require.NoError(t, err, "an Address that is not the request's address must not refuse the login")
	require.Equal(t, "user@corp.example", info.Subject)

	// Calibration: the library's default (ClientAddress nil, so r.RemoteAddr) refuses it.
	sp := *p.sp
	sp.ClientAddress = nil
	_, err = sp.ParseResponse(acsReq(), nil)
	ire, ok := errors.AsType[*csaml.InvalidResponseError](err)
	require.Truef(t, ok, "calibration: %v is not an InvalidResponseError", err)
	require.Containsf(t, ire.PrivateErr.Error(), "is not the client address",
		"calibration: the library no longer checks the Address; revisit NewProvider's ClientAddress hook")
}
