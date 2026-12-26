- **INV-CLI-version-signal-informs-only** The server's API version (the `Keyorix-Api-Version`
  header) only informs: every client the CLI builds, in all trust modes (system roots, CA file,
  stored pin, `login --ca-fingerprint`), goes through `apiclient.hardenedTransport`, which hands
  each API answer to one process-wide signal. On an epoch that differs from
  `cliversion.TargetAPIVersion`, or no header at all, it prints exactly one line per run to
  stderr naming the side to update, never to stdout, and returns every response unchanged, so
  a command's exit code and stdout are the same against any server epoch. A proxy's 502/503/504
  without the header and non-API paths do not decide it; the raw header value never reaches the
  terminal (only a parsed integer of at most 6 digits). `status` and `doctor` suppress the line
  and report the versions themselves, without refusing. Why: ADR-108 Amendment 2, security never
  depends on the CLI version. Guard: `cli/internal/apiclient/version_signal_test.go`
  (`TestVersionSignal_NeverRefuses`, `TestVersionSignal_OneLineNamingTheSide`,
  `TestVersionSignal_HostileHeader`, `FuzzVersionNotice`),
  `cli/internal/apiclient/transport_guard_test.go:TestEveryHTTPClientUsesHardenedTransport`,
  `cli/cmd/version_signal_test.go:TestNewAPIClient_AllTrustModesCarryVersionSignal`.
