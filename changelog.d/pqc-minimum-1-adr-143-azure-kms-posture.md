### Added

- `admin validate --posture` warns when encryption is on and `azure-kms` is the primary or a fallback key provider: Azure Key Vault wraps the KEK with RSA-OAEP-256, which is not quantum-resistant. A warning only; the exit code does not change.

### Documentation

- ADR-143 records the post-quantum scope as built: an inventory of every public-key use, the stale statements it corrects, and each deferred item with the condition that reopens it. `docs/post-quantum-transport.md` and `docs/design/pq-key-wrapping.md` carry dated corrections.
