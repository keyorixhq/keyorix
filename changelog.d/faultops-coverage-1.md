### Changed
- **The storage-fault sweep covers 15 more operations.** The audit checkpoint (REST and
  gRPC) and anomaly acknowledge, setup-link and invitation resend, self-share removal,
  break-glass review, SSO and SAML login begin, and the WebAuthn register/reauth/login/
  passwordless begin, reauth finish and passkey delete now run through every injected
  storage fault, with no partial commit. Test-only; no runtime behaviour changes.
