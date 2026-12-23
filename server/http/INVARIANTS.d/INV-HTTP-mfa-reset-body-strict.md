- **INV-HTTP-mfa-reset-body-strict** (#5684; held by `RequestMFAReset` and `ApproveMFAReset` since the fix) A state-changing MFA reset route acts only on a body that is exactly one JSON value (trailing
  JSON whitespace allowed), as `decodeStrictJSONBody` already does for `mfa.go` and `mfa_stepup.go` (#5649):
  a request or approve whose body carries a second value, garbage or NUL after the object is a 400 and
  creates no request row, records no approval, resets nothing. `CancelMFAReset` reads no body, so it is
  not subject to it (EXPECTED-DIFFERENCE). Size is capped by the global `MaxBodyBytesFor` middleware
  (`server/http/router.go`), not by the handlers. Guard: `server/http/handlers` `FuzzMFAResetBodyStrict`
  (oracles S1-S4; trailing data is a plain S1 violation, no Known class remains for request or
  approve) with the regression test `TestMFAResetBody_TrailingDataRefused` (and
  `TestMFAResetStateMachine_TrailingDataRefused`, red on the old bare decode), the cancel reproducer
  `TestMFAResetBody_KnownCancelIgnoresBody` and `TestMFAResetBody_SizeCapReachesHandlers`.
