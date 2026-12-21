### Testing
- **Vault policy differential harness.** `migrate/internal/vaultdiff` generates structured Vault ACL policy sets and boundary probe paths and evaluates them with a real Vault/OpenBao server (`VAULT_ADDR`/`VAULT_TOKEN`, skipped when unset) or a small in-repo evaluator; `FuzzVaultPolicyDiff` fails when a migrated grant is wider than the reference. Runbook: `docs/fuzzing/vault-diff-runbook.md`.
### Changed
- **Access plan: narrower stanzas.** `migrate plan-access` no longer proposes a broad allow when a more specific stanza on an overlapping path grants fewer capabilities; such an allow is reported as unmappable for manual review, as it already was for overlapping deny stanzas.
