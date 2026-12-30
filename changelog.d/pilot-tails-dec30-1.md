### Changed
- **`user create` insecure-flag warning wording.** The warning for the `--password` flag now uses the same text as the other secret-bearing flags and is written to the command's stderr. The flag is still refused and its value is never printed.
