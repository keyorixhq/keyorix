- **INV-HTTP-mfa-reset-body-strict** (OPEN: not yet held by `RequestMFAReset` and `ApproveMFAReset`,
  TODO-ISSUE) A state-changing MFA reset route acts only on a body that is exactly one JSON value (trailing
  JSON whitespace allowed), as `decodeStrictJSONBody` already does for `mfa.go` and `mfa_stepup.go` (#5649):
  a request or approve whose body carries a second value, garbage or NUL after the object is a 400 and
  creates no request row, records no approval, resets nothing. `CancelMFAReset` reads no body, so it is
  not subject to it (EXPECTED-DIFFERENCE). Size is capped by the global `MaxBodyBytesFor` middleware
  (`server/http/router.go`), not by the handlers. Guard: `server/http/handlers` `FuzzMFAResetBodyStrict`
  (oracles S1-S4; the two accepted classes are Known entries, so the target is green today) with
  reproducers `TestMFAResetBody_KnownTrailingDataAccepted` and `TestMFAResetBody_KnownCancelIgnoresBody`,
  which go red when the handlers become strict (then delete the Known class and keep the seeds), and
  `TestMFAResetBody_SizeCapReachesHandlers`.
