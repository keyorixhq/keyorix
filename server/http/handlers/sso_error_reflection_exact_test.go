package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// upstreamDetail stands for whatever an IdP token endpoint or a SAML library puts in
// its error text: it must never reach the browser's redirect fragment.
const upstreamDetail = "upstream-detail-7f3a"

// ssoErrorFragment returns the "error" value of the redirect fragment in loc.
func ssoErrorFragment(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	require.NoError(t, err)
	frag, err := url.ParseQuery(u.EscapedFragment())
	require.NoError(t, err)
	return frag.Get("error")
}

// TestIsSafeSSOError_WrappedSafePhraseIsNotSafe (HANDLER-ERRTEXT-MATCH-1): the allowlist
// holds core's WHOLE messages, so a wrapped error whose text merely contains one of them
// (an IdP error body that says "login state expired", a library error naming the email
// domain rule) is not safe. Before the fix isSafeSSOError used strings.Contains and
// returned true for every one of these.
func TestIsSafeSSOError_WrappedSafePhraseIsNotSafe(t *testing.T) {
	for _, phrase := range []string{
		"login state expired",
		"invalid or expired login state",
		"unknown SSO provider",
		"no Keyorix account matches this SSO identity",
		"email domain is not on the allowlist",
		core.SSOMsgGroupReconcileRefused,
	} {
		wrapped := fmt.Errorf("authorization-code exchange failed: %w",
			errors.New(`oauth2: "invalid_grant" "`+phrase+`; `+upstreamDetail+`"`))
		assert.False(t, isSafeSSOError(wrapped.Error()), "wrapped %q must be sanitized", phrase)
		assert.False(t, isSafeSSOError("saml: "+phrase+": "+upstreamDetail), "SAML-wrapped %q must be sanitized", phrase)
	}
}

// TestCompleteSSO_ExchangeErrorWithSafePhraseIsSanitized drives the real OIDC callback:
// the IdP token endpoint answers the code exchange with an error body that contains an
// allowlisted phrase. core wraps it as "authorization-code exchange failed: %w"; the
// redirect fragment must carry the generic text, not the IdP's wording.
func TestCompleteSSO_ExchangeErrorWithSafePhraseIsSanitized(t *testing.T) {
	cs := freshCoreS12(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const providerName = "testoidc_errtext_match"
	const completeURL = "https://app.example.com/sso/complete"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error":"invalid_grant","error_description":"login state expired, %s"}`, upstreamDetail)
	}))
	defer ts.Close()
	p := &core.SSOProvider{
		Name: providerName, Issuer: "https://idp.test.example", ClientID: "test-client-id",
		CompleteURL: completeURL,
		HTTPClient:  &http.Client{},
		OAuth: &oauth2.Config{
			ClientID:    "test-client-id",
			Endpoint:    oauth2.Endpoint{AuthURL: "https://idp.test.example/authorize", TokenURL: ts.URL},
			RedirectURL: fmt.Sprintf("https://app.example.com/auth/sso/%s/callback", providerName),
			Scopes:      []string{"openid", "email"},
		},
	}
	cs.SetSSOProviders(map[string]*core.SSOProvider{providerName: p}, staticJWKSResolver{key: &key.PublicKey})
	h := NewAuthHandler(cs, false)

	beginW := httptest.NewRecorder()
	h.BeginSSO(beginW, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/sso/"+providerName+"/login", nil), "provider", providerName))
	require.Equal(t, http.StatusFound, beginW.Code)
	authURL, err := url.Parse(beginW.Header().Get("Location"))
	require.NoError(t, err)
	state := authURL.Query().Get("state")
	require.NotEmpty(t, state)

	reqURL := fmt.Sprintf("/auth/sso/%s/callback?code=authcode&state=%s", providerName, url.QueryEscape(state))
	w := httptest.NewRecorder()
	h.CompleteSSO(w, bindToBegunBrowser(withChiParam(httptest.NewRequest(http.MethodGet, reqURL, nil), "provider", providerName)))

	require.Equal(t, http.StatusFound, w.Code)
	got := ssoErrorFragment(t, w.Header().Get("Location"))
	require.NotEmpty(t, got, "a failed exchange must redirect with an error")
	assert.NotContains(t, got, upstreamDetail, "the IdP's error body reached the browser")
	assert.NotContains(t, got, "authorization-code exchange failed", "core's wrapped exchange error reached the browser")
}

// TestCompleteSAML_ParseErrorWithSafePhraseIsSanitized is the SAML twin: ParseResponse
// fails with library text that contains an allowlisted phrase; core returns it as is.
func TestCompleteSAML_ParseErrorWithSafePhraseIsSanitized(t *testing.T) {
	stub := &stubHandlerSAML{parseErr: fmt.Errorf("saml: assertion rejected: login state expired: %s", upstreamDetail)}
	h, cs := authHandlerWithCorpSAMLDB(t, stub, false)
	require.NoError(t, cs.Storage().CreateSSOLoginState(t.Context(), &models.SSOLoginState{
		State: "relay-errtext-match", Nonce: "req-errtext-match", Provider: "corp",
		ExpiresAt: time.Now().Add(10 * time.Minute), CreatedAt: time.Now(),
	}))

	req := withChiParam(
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs",
			strings.NewReader("RelayState=relay-errtext-match&SAMLResponse=stub")),
		"provider", "corp",
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	bindToBegunBrowser(req)
	h.CompleteSAML(w, req)

	require.Equal(t, http.StatusFound, w.Code)
	got := ssoErrorFragment(t, w.Header().Get("Location"))
	require.NotEmpty(t, got, "a failed assertion must redirect with an error")
	assert.NotContains(t, got, upstreamDetail, "the SAML library's error text reached the browser")
}

// TestCompleteSSO_WholeSafeMessageStillReflected: the exact core messages keep reaching
// the browser (a stale login state is something the user can act on).
func TestCompleteSSO_WholeSafeMessageStillReflected(t *testing.T) {
	stub := &stubHandlerSAML{}
	h := authHandlerWithCorpSAML(t, stub)
	req := withChiParam(
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs",
			strings.NewReader("RelayState=no-such-state&SAMLResponse=stub")),
		"provider", "corp",
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	bindToBegunBrowser(req)
	h.CompleteSAML(w, req)

	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "invalid or expired login state", ssoErrorFragment(t, w.Header().Get("Location")))
}
