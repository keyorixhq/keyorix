### Security
- An audit outage no longer stops an operator from restricting a Connect connector that has no ref-grants yet: the first grant only narrows access, so it is applied and its audit row is owed. Adding a grant to an already-restricted connector still fails closed (#5067).
- A request refused because its session could not be re-read no longer copies the underlying error (for a recovered panic, the panic value) into its audit row; the row names the cause class and the server log keeps the detail (#5088).

### Changed
- Test-only: the fault-injection fuzzer now accepts the designed outcome of an MFA activation whose re-authentication audit row cannot be written (refused like a wrong password); stale duplicate tests were removed and a race test waits on lock barriers instead of fixed sleeps (#5087, #5069).
