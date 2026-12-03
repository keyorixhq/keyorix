### Documentation
- The 60-second quickstart now matches v0.97.0: `keyorix doctor` exists (its output is quoted), `login` and `mfa activate` accept `KEYORIX_PASSWORD_FILE` and `KEYORIX_MFA_CODE`, and the `admin` commands refuse an over-open secret file themselves.
- The hardening guide (§10) and the edge-deployment guide no longer say `keyorix bundle verify` checks against a key embedded in the release binaries. The v0.97.0 binaries embed none (#4889), no flag supplies one at run time, and the key has to be compiled in with `make build-cli TRUST_UPDATE_KEYS=...`.

### Fixed
- `keyorix trust --help` (and the generated CLI reference and man page) no longer says the public key "is embedded into release builds"; it says a binary trusts only the keys compiled into it at build time.
