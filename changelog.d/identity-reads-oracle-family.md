### Testing
- **Registered the identity-reads handler-oracle coverage family and closed a real
  gap it found.** SCIM Users/Groups reads, ServiceProviderConfig, SAML metadata and the
  SSO providers list were already end-to-end tested but uncounted; they are now
  registered against their existing tests. WebAuthn credentials listing had no
  cross-user isolation test despite a correctly-scoped storage query -- added
  TestListWebAuthnCredentials_Isolation (plus a no-leak-when-unauthenticated and a
  no-write check), red-proofed against a deliberately broken WHERE user_id = ? scope.
  Test-only; no runtime behaviour changes.
