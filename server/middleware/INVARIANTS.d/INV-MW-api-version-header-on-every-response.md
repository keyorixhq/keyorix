- **INV-MW-api-version-header-on-every-response** Every HTTP response carries exactly one
  `Keyorix-Api-Version` header holding `internal/version.APIVersion` and nothing else (never the
  build version or commit): success, 401, 403, the router's own 404 and 405, 429, 503, 504 and the
  500 Recovery writes after a panic. `APIVersion` is the first middleware in `server/http/router.go`,
  outside Recovery, so no later layer can answer before it ran. The value is information only: no
  server code allows or refuses a request because of a client's version (ADR-108 Amendment 2).
  Not covered: listeners other than the HTTP router (gRPC, the ACME helper). Guard:
  `server/middleware/api_version_test.go:TestAPIVersionHeader_OnEveryResponse`,
  `server/http/api_version_header_test.go:TestRouter_APIVersionHeaderOnErrorAnswers` (real router,
  anonymous and authenticated, also pins the router's missing-route 404 body the CLI matches).
