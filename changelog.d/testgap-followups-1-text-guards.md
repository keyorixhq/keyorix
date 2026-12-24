### Fixed

- CLI: the server text printed in a degraded-scan warning (access review, compliance, separation of duties, secret access), the project health name and classification keys, stale files after a bundle import, MFA recovery codes, role permissions, secret-explain fix steps and system feature names is now encoded for the terminal like the rest of the CLI output.

### Changed

- Tests: the CLI print-site guard follows the variable of a range over a text list, and the text-safety map guard now covers the unexported HTTP response types and anonymous nested structs (145 more classified fields).
