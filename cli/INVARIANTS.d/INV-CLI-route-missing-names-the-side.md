- **INV-CLI-route-missing-names-the-side** When the server has no route for a request, the
  CLI's error says the server does not know this command and which side to update (the CLI
  when the server reported a higher API epoch, the server otherwise), with the exit code the
  status always had (5 for 404, 1 for 405). The decision is `apiclient.RouteMissing`, from the
  bytes the server sends: exactly the router's JSON 404/405 body, or an older server's
  net/http "404 page not found" / empty 405. A handler's 404 (a missing secret carries
  `details.reason`, other resources their own message) and every 403 (ADR-096's answer for
  absent and not-yours alike) keep their own wording. Every command reaches it through
  `apiError` / `httpStatusError`. Not covered: a handler passing through an error whose text
  is exactly "not found" with no details reads as a missing route (same exit code). Guard:
  `cli/internal/apiclient/route_missing_test.go:TestRouteMissing_Shapes`,
  `TestRouteMissing_AdviceFollowsTheServerEpoch`,
  `cli/cmd/route_missing_test.go:TestRouteMissing_ErrorNamesSideAndKeepsExitCode`; the server's
  bodies are pinned by `server/http/api_version_header_test.go:TestRouter_APIVersionHeaderOnErrorAnswers`.
