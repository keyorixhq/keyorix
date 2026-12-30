// Package csrfguard holds the session-bound CSRF rule server/middleware's
// CSRFProtection.Require applies: Check, the Keyring whose HMAC binds a token to
// a session (Token, Verify, and the stored encoding), and the three names the
// rule reads (the session cookie, the CSRF cookie and the CSRF header). It
// performs no I/O and writes no response; loading the ring from storage
// (system_metadata, csrf_hmac_keyring) stays in server/middleware.
//
// It exists so the rule can be fuzzed cheaply. Go's fuzzer tracks coverage over
// every package the test binary links, and each input costs several passes over
// that coverage map. A fuzz target in package middleware links middleware's whole
// dependency tree (core, storage, auth caches); the same target here links only
// the standard library (see internal/auditverify/anchorbundle/doc.go and
// internal/core/rules/doc.go for the same move elsewhere in this codebase).
//
// Rules for this package:
//   - It must stay a leaf: it may import only the standard library, nothing
//     else from this module. TestCSRFGuardStaysALeaf enforces this.
//   - CSRFProtection.Require (server/middleware/csrf.go) calls Check and only
//     turns its answer into the 403 response; no second copy of the rule
//     exists. The response itself stays in middleware and is covered by
//     csrf_test.go.
//   - middleware.SessionCookieName, CSRFCookieName and CSRFHeaderName are
//     constants aliased to the ones here, so the name a cookie is issued under
//     and the name the rule reads cannot drift apart.
package csrfguard
