### Security

- A login, session refresh or setup-link sign-in whose session write reported an
  error while the row had in fact been written, after the client had already
  disconnected, no longer leaves that session live with nobody holding it. The
  server now checks for the row even though the request is gone and deletes it
  (audited as `auth.undelivered_session_revoked`). Before, the check failed
  together with the request and the session stayed live until it expired.
