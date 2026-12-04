### Documentation
- **`docs/operations/pilot-install.md` matches main again (PILOT-INSTALL-TRUTH-DEC-1).** The Compose backup streams the archive out with `exec -T ... cat` instead of `docker compose cp` from the backend's `/tmp` tmpfs (which `docker cp` cannot read); `ps`, `pull` and `up` carry `--profile tls` because `caddy` and `caddy-init` are in that profile; the uid 1001 note says `init-secrets.sh` refuses before writing anything; the audit-chain monitoring text says `keyorix doctor` reports NOT PROVEN as a warning with exit 0 and that `keyorix audit verify` is the command to monitor; `admin verify-audit` lists exit codes 0 to 4; the SIEM alert includes `spool_corrupt`. `docs/operator/upgrade-rollback.md` uses `exec -T` on every line of its backup block.

### Testing
- **A docs guard for the pilot install page.** `internal/docsdrift` fails if `pilot-install.md` copies from the backend's `/tmp` with `compose cp`, or runs `up`, `ps` or `pull` without `--profile tls`.
