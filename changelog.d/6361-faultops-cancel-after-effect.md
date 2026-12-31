### Security

- A password-setup or invitation link whose sign-in committed after the client
  had disconnected (the new session deleted undelivered) is now recorded in
  `setup_token.consume_error` as applied: the link is spent and the new
  password is set. When the server cannot tell whether it committed, the event
  says so. Before, both cases were recorded as "nothing granted, the link still
  works", which was false. The response to the client is unchanged.

### Testing

- The storage fault suite now cancels the request right after a storage write
  lands, for every operation that issues a session (sign-in, MFA, WebAuthn,
  SAML, SSO, impersonation, refresh, setup and invitation links, and login with
  lockout enabled). It checks that a session either reached the client or was
  removed, and that account and audit state agree. A new guard fails when an
  operation that writes a session is missing from that list.
