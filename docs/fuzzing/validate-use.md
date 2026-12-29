# Validate/use consistency: checker and consumer must read a value the same way (KVALUSE-1)

A value that one function checks and another function uses is safe only if both extract the
same security-relevant facts from it. This page lists every (validator, consumer) pair found by
reading the code, the harness that compares the two readings, and what each harness does not
verify. Test code only; no production change.

## How the list was established

By reading, not by a generator: `git grep` for URL validators and dial hooks (as in
[`dsn-ssrf.md`](dsn-ssrf.md), which this page builds on and does not repeat), for body readers
in `server/middleware` (`io.ReadAll(r.Body)`, `json.Unmarshal`), for request `Content-Type`
inspection in `server/` and `internal/core/rules`, for `filepath.IsLocal` / `Join` / `Clean`
sites, and for the `return_to` writers. Nothing proves the list complete: a pair that reads a
value through a helper whose name I did not search for is missed. Verify by grep before relying
on "not present".

## Pairs and harnesses

| # | Pair (validator -> consumer) | Facts compared | Harness | Status |
|---|---|---|---|---|
| 1 | Webhook / notification / SIEM / evidence URL: scheme-host validator -> `netutil.Dialer` and the HTTP client (injected resolver and dial seams, redirect refusal or same-host) | scheme, host, port, resolved address class per answer | `FuzzWebhookSSRFGuard` (`internal/notifychan`), `FuzzSSRFGuardDifferential` (`internal/netutil`), `FuzzEgressGuardParity` (`internal/evidencesink`), the transport egress-parity and resolver-rebinding targets listed per site in [`dsn-ssrf.md`](dsn-ssrf.md) | built before KVALUSE-1; seed run green here for the first two, `internal/evidencesink` does not build offline (module `aws-sdk-go-v2/service/s3` missing from the local module cache), not run |
| 2 | Hostname / IP spelling forms (decimal, octal, hex, short, IPv4-mapped, zone, trailing dot, userinfo, fragment) -> same dial guard | address class of the dialed IP | `egressref.FuzzHTTPSOrLoopbackHTTP` and the per-site `*_urlforms_test.go` tables ([`dsn-ssrf.md`](dsn-ssrf.md)) | built before KVALUSE-1 |
| 3 | Archive entry name -> staging join (`ExtractArchive`, `stageFile`, `StagedPath`) | local-ness, normalised path | `FuzzExtractArchivePathSafety` (`internal/backupfmt`) | built before; seed run green |
| 4 | Bundle component path -> `safeJoin` | containment under destDir | `FuzzComponentPathContainment` (`pkg/bundleverify`) | built before; seed run green |
| 5 | Config key-material path -> `SafePath` -> `resolve` | no `..`, containment for relative paths | `FuzzSafePathConfinement` (`internal/keyfiles`) | built before; seed run green |
| 6 | `return_to`: `rules.SanitizeReturnTo` -> `http.Redirect` Location writer (`AuthHandler.redirectFragment`) | Location scheme/host/path, fragment key set, `return_to` value | `FuzzReturnToOpenRedirectDifferential` (resolves against the origin; built before) and **new** `FuzzValidateUseReturnToLocation` (drives the real writer, reads the facts out of the emitted header) | new target added |
| 7 | Body scope for `POST/DELETE /api/v1/user-roles`: `middleware.ScopeFromRoleAssignmentBody` -> `RBACHandler.AssignRole` / `RemoveRole` decode | `(project_id, environment_id)` | **new** `FuzzValidateUseRoleScope` | new target added |
| 8 | NUL refusal: `RejectNULInput` body scan (`nulscan.JSONHasNUL`) -> handlers' JSON decode | "a decoded key or string holds U+0000" | **new** `FuzzValidateUseNULScan` | new target added |

New files: `server/http/handlers/validate_use_role_scope_fuzz_test.go`,
`server/http/handlers/validate_use_return_to_location_fuzz_test.go`,
`server/middleware/nulscan/nulscan_fuzz_test.go` (the scan and its target moved into the leaf `server/middleware/nulscan`, so the fuzz binary no longer carries the middleware package's coverage map); fuzz-rig entries under
`scripts/fuzzing/targets.d/`.

## Pairs not covered, with reasons

- **Content-Type and charset.** No handler or middleware inspects the request `Content-Type`
  (`git grep` for `Header.Get("Content-Type")`, `ParseMediaType`, `ParseForm`, `FormValue` over
  `server/` and `internal/core/rules`, non-test files, finds only `server/http/handlers/saml.go`
  `ParseForm` / `PostFormValue("RelayState")`). The handlers decode JSON regardless of the header
  and `RejectNULInput` says so and tests it (`TestRejectNULInput`, rows with no type, text/plain,
  form type). So there is no checker/consumer pair keyed on the header. The SAML `RelayState`
  pair (form value -> `BeginSAML`/`CompleteSAML` return-to) was not read in this pass.
  Charset: encoding/json is UTF-8 only; no charset negotiation exists to differ.
- **JSON duplicate keys and number forms in other middlewares.** Only one middleware decodes a
  body into scope facts (`ScopeFromRoleAssignmentBody`), plus the NUL scan; other body readers
  were not searched beyond `server/middleware` and `server/http/handlers/json_decode_boundedwork_fuzz_test.go`'s
  list of decode sites. Handler-to-handler double decodes elsewhere in the repo were not enumerated.
- **gRPC.** Role scope on the gRPC path (`RoleGRPCService.AssignRole`) reads typed protobuf
  fields once; no second parse. Not harnessed.
- **Path and query NUL** (`hasNUL` on `r.URL.Path` / `RawQuery`) versus chi path decoding: not
  harnessed; needs a router in the loop (runbook).
- **Parsers outside Go** (reverse proxy, browser, SPA): see
  [`validate-use-proxy-runbook.md`](validate-use-proxy-runbook.md).
- **`internal/evidencesink` parity fuzz** could not be built offline; relied on the existing
  record only.
- Sites S26, S27, S29, S32 of [`dsn-ssrf.md`](dsn-ssrf.md): not re-read there, not re-read here.

## Oracles: what each does not verify

- **Role scope (7).** Compares the middleware's scope with the scope from a reproduction of the
  handler's `json.NewDecoder(r.Body).Decode(&req)` into the handler's own request types, not with
  the running handler (its core call needs a database). A source check
  (`TestValidateUseRoleScope_HandlersDecodeWithJSONDecoder`) fails if either handler stops using
  that decode. Not verified: validator tags, expiry checks and core authorisation after the decode,
  router wiring, a body-rewriting proxy, the reject direction (middleware error is fail-closed,
  counted never asserted). Expected green: both sides use `encoding/json`, so the target guards a
  future change of library or struct shape.
- **NUL scan (8).** Only "scan misses a NUL the decoder produces". Not path, query, exempt routes,
  non-JSON body decoders, or storage behaviour. The reverse direction (over-refusal) is allowed.
- **Return-to Location (6).** Facts of the header the Go writer emits for a fixed operator base.
  Not the browser or `web/src` navigation of the value, not the base URL.
- Seed-only runs of the existing targets prove those targets still compile and pass their seeds,
  not that they find anything new.

## Red proofs

Each new target has a planted counterpart that the oracle must catch (the test fails if it does not):

| Target | Planted | Why it differs |
|---|---|---|
| role scope | `plantedFirstKeyWins` (token-stream reader, first duplicate wins, case-sensitive names) | different library semantics from `encoding/json` |
| NUL scan | `plantedRawByteOnly`, `plantedNoEscapeParity` | miss `\u0000`; mis-count an escaped backslash |
| return-to Location | `plantedRawLocation` (unencoded fragment) | `&` / `#` in an accepted value adds a fragment key |

The planted readers live in the test files; production code was not mutated (rules forbid it
without the coordinator), so a red proof against the production function itself is not claimed.

## Findings

None. All three new targets are green on their seeds and on a short fuzz run each (90 to 100 s,
2 workers); that is a smoke run, not a soak. Classification of anything the pairs allow today:
EXPECTED-DIFFERENCE only, for example the handler decode accepts trailing data after the first JSON
value while `json.Unmarshal` in the middleware rejects it (the route then refuses before the
handler runs, fail-closed).
