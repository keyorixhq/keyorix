### Documentation
- **Air-gapped install proof for v0.97.0.** `docs/operations/airgap-proof.md` records an install (SQLite and PostgreSQL over TLS), secret create/get, offline bundle verify/import, offline license install/status and `audit verify` inside a loopback-only network namespace, with no dial attempt seen, and what was not proven. Fixes: the air-gapped runbook and the offline checklist now say where `offline-install.sh` comes from and that INSTALL-WITH-AI.md's numbered steps need a network; `SELF_HOSTING.md` says the Compose path needs one; ADR-064/065 say `bundle build` and `license issue` are not in the release and that the release embeds no update or license key.

### Testing
- **`scripts/airgap-proof/`** (loopback-only namespace without root, connected-side preparation, install driver, local TLS PostgreSQL, `airgapkit` stand-in for the removed `bundle build` / `license issue`).
