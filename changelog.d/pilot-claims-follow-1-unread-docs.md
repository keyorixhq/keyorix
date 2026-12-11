### Documentation
- The hardening guide, threat model, key-hierarchy threat model, architecture table and integrity-posture page no longer put the `tpm` provider next to KMS/HSM as protection against a compromised host. They say what the seal does today: it binds the KEK to one TPM chip, so a copy of the disk does not open on another machine, and it is not bound to a boot state, so code running on that machine can ask the TPM for the key. Remote attestation and PCR policies are stated as designs (ADR-117, ADR-119), not built.
- The KMS wording says a copy of the disk holds no KEK, and that code on the host with the host's cloud credentials can still ask the KMS to unwrap.
- The hardening guide says SQLite defaults to `audit_durability: strict` and accepts `standard` only when set; it no longer says SQLite is always strict. The Vault / OpenBao column is marked as taken from their documentation, not measured. The #4889 note describes the current build rule.
- SDLC.md: the commit-author counts and the fuzz-target count are dated and give the command that reproduces them. SOC2-CONTROLS.md and SECURITY-VERIFICATION.md now say 18 required status-check contexts, as SDLC.md does (they said 11); the SOC2 SIEM line no longer says "near-real-time" and names the best-effort queue; the SECURITY.md pointer is a real link.
- pg-pilot-proof.md: #4940 is recorded as merged (`migratecheck` exempts `secret_versions.cache_epoch`), and #5016 as closed.

### Testing
- Documentation only. `go test ./internal/docsdrift/`, `scripts/check-doc-links.py` and `scripts/changelog-assemble.sh --check` pass on this branch; each changed claim was checked against the code, config defaults or issue state named in the pull request body.
