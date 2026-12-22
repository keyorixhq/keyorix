### Changed
- **One definition of displayable text in the HTTP middleware's log helper.** `stripControl` (request URI, request id, username and error text in access, auth and panic-recovery log lines) now uses the shared `pkg/textsafety` rune set, so bidirectional formatting characters are removed from those log values as well. Everything it removed before is still removed.
