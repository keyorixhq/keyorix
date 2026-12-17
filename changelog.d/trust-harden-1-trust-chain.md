### Added

- Trust keys: a key line may carry its last valid day, `key-id=base64@YYYY-MM-DD`. Binaries refuse the key from 00:00 UTC on the next day by their own clock, with an error naming the key-id and the date; lines without the suffix keep working unchanged. `make trust-keys-check` refuses a suffix that is not a calendar date or lies in the past. See `docs/operations/trust-key-custody.md`.
