### Testing
- **SSO state sequence tests.** `internal/core/sso_state_sequence_test.go` drives replay, double click, cross-request nonce or `InResponseTo`, PKCE verifier mismatch, expiry, missing parameters, cross-protocol callbacks and first-federation races through the real OIDC and SAML completion paths on SQLite with a loopback IdP; the SSO state audit doc now points each cell at its test.
