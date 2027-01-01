### Documentation
- **SCIM offboarding walk against a real server.** `docs/howto-scim-offboarding-walk.md`
  records SCIM `PATCH` (both `active:false` shapes), `PUT` and `DELETE` against a native
  `keyorix-server` on SQLite and on PostgreSQL, with the status code of every credential
  the leaver held (two web sessions, a password session, a PAT, a step-up grant, a received
  share, an open gRPC audit stream, a machine token) after each call, the measured
  revocation gap, and what re-activation does and does not bring back.
