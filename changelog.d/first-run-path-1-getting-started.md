### Documentation

- New `docs/getting-started.md`: one first-run path (release binary, SQLite, start the server, first secret, read it back), with the README and `docs/operations/quickstart-60s.md` pointing to it. The README now lists SAML, TPM, the audit trail, the Kubernetes operator, MCP and the compliance mappings under "Next steps".
- `docs/migrate-from-vault.md` now opens with the shortest working path (assess, dry run, migrate one project, verify), with the long reference below it. A note records that the migration token needs `secrets.read` as well as `secrets.write`; step 2 named `secrets.write` only.
