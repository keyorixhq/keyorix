### Fixed
- **Audit log in the web UI.** A failed `audit export-checkpoint` (`admin.audit_checkpoint_exported_failed`) now shows as "Audit checkpoint export failed" instead of the raw event name; the web label-parity test was red on `main` without it.

### Documentation
- **State map and dependency posture.** The state-map rows for `audit export-checkpoint` and `audit export-checkpoint-key` now say the audit row is recorded before the file is written; `docs/security/SDLC.md` states that the root CI-tooling lockfile (cdxgen) is build tooling that never reaches a release artefact.
