- **INV-FUZZCLOUD-oapiruntime-types-no-panic** `github.com/oapi-codegen/runtime/types`
  (v1.10.0, the version root, `cli/go.mod` and `migrate/go.mod` all require)
  never panics or hangs on attacker-controlled bytes: `(*types.Email).UnmarshalJSON`,
  `(*types.Date).UnmarshalJSON`, `(*types.Date).UnmarshalText`,
  `(*types.Duration).UnmarshalJSON`, `(*types.Duration).UnmarshalText`, and
  `(*types.File).UnmarshalJSON` return an error (or nil) for any input of up to 64KB
  (an input cap, not an allocation measurement). Additionally, for `Email` and `Date`,
  a successful `UnmarshalJSON` followed by `MarshalJSON` and a second `UnmarshalJSON`
  of the re-marshaled output produces the same value, for every accepted input with no
  tolerated class: since v1.10.0 (oapi-codegen/runtime#200, #4797) `Email.UnmarshalJSON`
  rejects a quoted local part that would not round-trip (`"a b"@example.com`,
  `"a@b"@x.com`, `" 0"@0`) instead of storing it. Any marshal failure or divergence
  after a successful unmarshal is a violation. Reachability: only `Email` is used by
  shipped code (five fields in `cli/internal/apiclient/types.gen.go`, all in request
  bodies built from operator input via `cliEmailAddress`; the CLI decodes response
  emails as plain strings, `cli/cmd/hostile_email_response_test.go`); `Date`,
  `Duration` and `File` are library-hardening targets with no Keyorix call site.
  Does NOT cover `types.UUID` (not imported in `types.gen.go`), timing or
  constant-time properties, or semantic correctness of the parsed values. Why: the
  `types` subpackage is the decoding surface (not `StyleParamWithLocation`, which is
  outbound-only). Guard:
  `FuzzOapiRuntimeEmail`, `FuzzOapiRuntimeDate`, `FuzzOapiRuntimeDuration`,
  `FuzzOapiRuntimeFile` (`fuzz/thirdparty/oapiruntime/oapi_runtime_types_fuzz_test.go`);
  oracles red/green-validated by `TestOraclePanic_RedGreen`, `TestOracleHang_RedGreen`,
  `TestOracleIdempotence_RedGreen` and `TestOracleEmailMarshalFailure_RedGreen`
  (`oapiruntime_oracle_validation_test.go`, which drive the same
  `emailRoundTripViolation` / `dateRoundTripViolation` / `runOp` the fuzz bodies call);
  the upstream fix is pinned by `TestUpstreamEmailQuotedLocalPartStaysFixed`
  (`upstream_email_quoted_localpart_guard_test.go`); version lockstep with `cli` and
  `migrate` by `TestRuntimeVersionMatchesShippedModules`.
