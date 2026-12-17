### Security

- Trust keys: `KeyRegistry.Add` (`pkg/trust`) now refuses a small-order public key (for example the identity point, under which one fixed signature verifies for every message) and a non-canonical encoding, naming the key-id, so a binary built with such a key fails at startup instead of trusting forgeries. The release gate `make trust-keys-check` refuses the same keys, so such a key cannot be committed for a release either. No released key was affected; no production key exists yet.
- Server image: only a `v<digit>...` tag build embeds the trust keys from `deploy/trust/`. The nightly image (`VERSION=main`) and local builds embed no key even once the files are committed, as `server/Dockerfile` already claimed.

### Added

- Trust keys: a key line may carry its last valid day, `key-id=base64@YYYY-MM-DD`. Binaries refuse the key from 00:00 UTC on the next day by their own clock, with an error naming the key-id and the date; lines without the suffix keep working unchanged. `make trust-keys-check` refuses a suffix that is not a calendar date or lies in the past. See `docs/operations/trust-key-custody.md`.
