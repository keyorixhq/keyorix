### Fixed

- CLI version-skew check: the server's `minimum_cli_version` floor is now compared with SemVer 2.0.0 precedence (`pkg/releasever`), so a pre-release CLI such as `0.98.0-rc.1` no longer passes a final floor of `0.98.0`, and a final CLI is no longer refused by a pre-release floor of the same number. An unparsable version on either side still fails open to the API-epoch check, as before.
