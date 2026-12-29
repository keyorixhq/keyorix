### Fixed
- **RC gate: the air-gap leg's `boot` and `autocert` configs set the encryption opt-out.** They wrote `storage.encryption.enabled: false`, which the server refuses with exit 78 unless `storage.encryption.insecure_disable_encryption_at_rest: true` is set, so the `boot` config never started the server and the leg failed before its `/health` check. Both configs now carry the opt-out (the `autocert` leg still gets its own `auto_cert ... not available in this build` refusal).
- **`internal/awstransport` is inventoried in the egress allowlist.** `TestEgressSitesAreInventoried` found no row for the shared AWS SDK client builder in `docs/security/egress-allowlist.tsv` and failed in enforce mode (nightly, #6165).

### Documentation
- New upgrade note `docs/upgrading.d/key-generation-refusal-exit-78.md`: the refusal to generate a new DEK over a database that already records a DEK epoch or holds encrypted secret versions exits 78 instead of 1, and what a supervisor or health script must expect.
