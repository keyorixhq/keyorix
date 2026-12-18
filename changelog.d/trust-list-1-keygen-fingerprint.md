### Security

- **`keyorix trust keygen --force` no longer replaces a signing key pair it is not told about (T-06).** `--force` now needs `--replaces <key-id>=<base64>`, the public key line of the pair being replaced; a missing or wrong line, or a pair whose public half is gone, leaves both files unchanged. keygen also refuses, before writing anything, a key-id the release gate refuses (for example one with a Cyrillic look-alike letter); it used to write that pair and print a line no release could ship. Breaking change, accepted before 1.0 (there are no deployments yet).

### Added

- **`keyorix trust list [path]`** shows key-id, purpose, validity end, whether the key is past it (UTC) and the SHA-256 fingerprint for each trusted public key: the keys embedded in the binary it runs, or, with a path, the lines of a `deploy/trust` key file or directory, judged by the same parser and registry the binary uses. `-o json|yaml` for scripts.
- **One trust key fingerprint**, `pkg/trust.Fingerprint`: SHA-256 of the raw 32-byte Ed25519 public key, 64 lowercase hex digits (`printf '%s' <base64> | base64 -d | shasum -a 256`), plus a paper form of its first 32 digits in groups of four. keygen and list print it; `docs/operations/trust-key-custody.md` defines it.

### Changed

- **`keyorix trust keygen` requires `--valid-until YYYY-MM-DD`** (not before today, UTC) and prints the purpose, the fingerprint (full and paper form) and the exact line to commit in `deploy/trust/<purpose>.pub`, `<key-id>=<base64>@<date>`, before the one-off `-ldflags` snippet (which now carries the date too). Breaking change before 1.0.
- **`keyorix license status` exits 1 when the installed token is invalid or expired (T-22).** It still prints the status first; `active`, `expiring_soon` and `none` exit 0. Breaking change before 1.0 for a script that read only stdout.

### Documentation

- `docs/operations/trust-key-custody.md`: the keygen step with `--valid-until`, its new output, and a "Key fingerprint" section; `deploy/trust/README.md` points at the "Line to commit" and `trust list`. The `trust` command help now names both subcommands.

### Testing

- `pkg/trust`: `TestFingerprint_IsSHA256OfRawKey` (RFC 8032 test 1 public key, value computed with `shasum`), `TestParseKeyFile_SameVerdictAsTheBinary` (every row of `testdata/keyfile-cases.tsv` gives the binary's verdict and the gate's line number), `TestKeys_ValidUntilAndExpiredAgreeWithVerify`.
- `cli/cmd`: `trust_keygen_list_test.go` (keygen output, refusals before any write, `--force`/`--replaces`, `trust list` table, JSON and malformed files, `license status` exit codes) and `trust_behaviour_test.go`; `scripts/release/trustembed` builds with the new keygen flags.
