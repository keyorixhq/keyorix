### Documentation

- New how-to pages: adding a project member and a CI identity with the exact commands (`docs/howto-members-and-ci.md`), and enabling the MCP server, the Kubernetes operator and offline update bundles (`docs/howto-enable-mcp.md`, `docs/howto-enable-k8s-operator.md`, `docs/howto-enable-airgap-bundles.md`). They are linked from the getting-started "Next steps" table.
- The Vault migration guide now creates its token with both `secrets.read` and `secrets.write`, as the migration needs both.
