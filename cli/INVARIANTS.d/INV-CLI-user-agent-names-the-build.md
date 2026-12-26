- **INV-CLI-user-agent-names-the-build** Every HTTP request the CLI sends carries
  `User-Agent: keyorix-cli/<version>`, set by the same transport that reads the server's API
  epoch (`hardenedTransport` in `cli/internal/apiclient`), on a clone of the request so the
  caller's request is never modified. Like the epoch, it is information only: nothing on
  either side allows or refuses a request because of it (ADR-108 Amendment 2). Guard:
  `cli/internal/apiclient/version_signal_test.go:TestUserAgent_OnEveryRequest`, and
  `cli/cmd/version_signal_test.go:TestNewAPIClient_AllTrustModesCarryVersionSignal` (its
  server answers 400 to any other User-Agent, in every trust mode).
