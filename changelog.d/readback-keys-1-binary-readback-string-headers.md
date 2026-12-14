### Internal
- **`binary-readback.sh keys` reads the embedded key lists, not raw bytes.** The release
  checklist step failed on the server and airgap binaries with one spurious pair,
  `tls=preferredallowallfilesallowAllFilescompress=`: Go packs string literals without
  separators, and four neighbouring literals matched the 44-character `id=value` pattern.
  The script now asks `scripts/release/readbackkeys` for every Go string variable whose exact
  value is a `keyID=base64` list (string headers in the binary's data sections, ELF and
  Mach-O), so unrelated literals no longer count, while a wrong, missing, extra or malformed
  embedded key still fails. Regression test: `TestBinaryReadbackKeysReadsOnlyEmbeddedLists`
  (`scripts/release`).
