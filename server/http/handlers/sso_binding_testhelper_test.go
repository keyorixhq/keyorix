package handlers

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"testing/iotest"

	"github.com/keyorixhq/keyorix/server/middleware"
)

// bindToBegunBrowser makes req look like it comes from the browser that began the
// login it carries: it adds the binding cookie holding the request's own
// state (the `state` query value of an OIDC callback, the RelayState form value of
// a SAML ACS post). Tests that exercise what happens after the browser binding
// (core's state, assertion and provisioning handling) call it; the tests that
// exercise the binding itself (sso_binding_test.go) build the cookie by hand.
func bindToBegunBrowser(req *http.Request) *http.Request {
	state := req.URL.Query().Get("state")
	if req.Method == http.MethodPost && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err == nil {
			req.Body = io.NopCloser(bytes.NewReader(raw))
			if vals, perr := url.ParseQuery(string(raw)); perr == nil {
				state = vals.Get("RelayState")
			}
		} else {
			// Keep the failing body: a test of the ParseForm error branch needs it.
			req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(err)))
		}
	}
	if state != "" {
		// Under both names: the handler reads the one the request's Secure decision
		// picks (middleware.SSOBindCookieNameFor), which these tests do not vary.
		for _, secure := range []bool{false, true} {
			req.AddCookie(&http.Cookie{Name: middleware.SSOBindCookieNameFor(secure), Value: state})
		}
	}
	return req
}
