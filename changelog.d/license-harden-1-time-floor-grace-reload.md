### Security
- **A licence is never judged at a time earlier than the build date of the binary.** A restored database, a deleted clock mark or `keyorix bundle import` (which keeps no mark) plus a clock set back no longer revive a licence that expired before the build. `bundle import` also never judges earlier than the release date of the last verified import in `--dest`. A clock below the floor is named with a WARNING; a licence in date at the floor keeps granting (FABLE-INFOSEC-LICENSE-1 F3, FABLE-INFOSEC-SUPPLY-1 F5).

### Changed
- **One licence grace period everywhere.** `keyorix bundle import --server-config <file>` judges with the server's `license.grace_hours`; `license install/status --grace-hours` converts through the same function as the server (F5).
- **The server re-reads the licence file every minute** and uses a replaced licence without a restart; a missing or half-written file never drops the licence in use (F6).
- **Replicas record their licence fingerprint** (state and token SHA-256) in `system_metadata` and log a WARNING when they disagree (F7).
