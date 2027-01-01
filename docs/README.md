# Keyorix documentation

## Operator path (start here for a pilot install)

| Step | Document |
|------|----------|
| The one supported pilot install, step by step | [operations/pilot-install.md](./operations/pilot-install.md) |
| PostgreSQL with the single binary (config, password file, database TLS) | [operations/postgres-single-binary.md](./operations/postgres-single-binary.md) |
| Binaries, first admin, first secret | [QUICK_START.md](../QUICK_START.md) |
| Install with an AI assistant, no secret typed or shown | [INSTALL-WITH-AI.md](../INSTALL-WITH-AI.md) |
| Docker Compose + PostgreSQL, TLS, backups, metrics, troubleshooting | [SELF_HOSTING.md](./SELF_HOSTING.md) |
| Kubernetes | [Helm chart](../deploy/helm/keyorix/README.md) |
| Every `keyorix.yaml` key and environment variable | [CONFIGURATION.md](./CONFIGURATION.md) |
| Let people sign in with your OIDC identity provider: config, callback URL, account linking, troubleshooting | [howto-sso-oidc.md](./howto-sso-oidc.md) |
| Hardening | [security/hardening-guide.md](./security/hardening-guide.md) |
| Backup, restore and offline audit anchors (also air-gapped) | [AIRGAP_RUNBOOK.md](./AIRGAP_RUNBOOK.md) |
| Upgrading | [UPGRADING.md](./UPGRADING.md) |
| Versioning and deprecation policy (draft) | [VERSIONING.md](./VERSIONING.md) |
| Verify a release: signatures, SBOMs, provenance, images, charts (also air-gapped) | [operator/verifying-releases.md](./operator/verifying-releases.md) |
| Key rotation: preflight, verify, rollback, what not to do | [operator/key-rotation-runbook.md](./operator/key-rotation-runbook.md), steps and output in [operator/j6-key-rotation.md](./operator/j6-key-rotation.md) |
| Web UI CSRF tokens bound to the session: where the key lives, rotating it (`admin rotate-csrf-key`), troubleshooting | [operator/csrf-session-binding.md](./operator/csrf-session-binding.md) |
| Lost admin, lost authenticator code (TOTP) | [operator/lost-totp-runbook.md](./operator/lost-totp-runbook.md), [operator/j5-lost-admin.md](./operator/j5-lost-admin.md) |
| Emergency access (break-glass), including when the audit log is down | [operator/break-glass-runbook.md](./operator/break-glass-runbook.md) |
| Licence degraded after a clock change: the recorded clock mark, recovery | [operator/licence-clock.md](./operator/licence-clock.md) |
| Which runbook gaps are fixed, which remain (status table) | [operator/pilot-runbook-gaps.md](./operator/pilot-runbook-gaps.md) |
| Known limitations: what a pilot operator can meet, workaround, where it is tracked | [operator/known-limitations.md](./operator/known-limitations.md) |
| Keyorix Connect: who can list and read a connector, project scope, machine identities | [operator/connect-access.md](./operator/connect-access.md) |
| Audit chain reports BROKEN or INDETERMINATE: triage, evidence | [operator/audit-chain-break-runbook.md](./operator/audit-chain-break-runbook.md) |
| Troubleshooting | [operator/j7-troubleshooting.md](./operator/j7-troubleshooting.md) |
| PostgreSQL tuning, audit durability | [PERFORMANCE.md](./PERFORMANCE.md) |
| PostgreSQL TLS with your own CA (`verify-full`, `ssl_root_cert`) | [operator/postgres-tls.md](./operator/postgres-tls.md) |
| Hardware sizing: what decides it, tiers, how to measure your own | [SIZING.md](./SIZING.md) |
| Edge and industrial devices | [edge-deployment.md](./edge-deployment.md) |
| A guided tour of the CLI | [operator/demo.md](./operator/demo.md) |

## Using Keyorix

- [API_REFERENCE.md](./API_REFERENCE.md): REST API (complete) and gRPC (partial surface, ADR-105).
  The machine-readable spec is [openapi.yaml](../server/http/handlers/openapi.yaml), served at
  `/openapi.yaml` and `/swagger/` when `server.http.swagger_enabled` is true.
- [cli-reference.md](./cli-reference.md): every `keyorix` command, flag and example, generated
  from the command tree (man page: [man/keyorix.1](./man/keyorix.1)).
- [SECRET_SHARING_USER_GUIDE.md](./SECRET_SHARING_USER_GUIDE.md): sharing.
- [MIGRATION.md](./MIGRATION.md), [migrate-from-vault.md](./migrate-from-vault.md): importing secrets.
- [CI_CD.md](./CI_CD.md): fetching secrets in GitHub Actions, GitLab CI and CircleCI.
- [k8s-serviceaccount-auth.md](./k8s-serviceaccount-auth.md): a Kubernetes workload authenticates with its ServiceAccount token (no stored Keyorix secret).
- [dynamic-secrets-postgresql.md](./dynamic-secrets-postgresql.md): short-lived PostgreSQL credentials with a TTL, issue and revoke.
- [sdks.md](./sdks.md): Go, Python, Node.js and Java SDKs.

## Security

- [SECURITY.md](./SECURITY.md): features and reporting.
- [security/architecture.md](./security/architecture.md): encryption, key management, authn/authz, transport.
- [security/SECURITY-MODEL.md](./security/SECURITY-MODEL.md) and [compliance/](./compliance/README.md).
- [project-soft-delete-lifecycle.md](./project-soft-delete-lifecycle.md): what a project delete, restore and purge do to secrets, grants, shares and machine identities.

## Development

- [TESTING_FRAMEWORK.md](./TESTING_FRAMEWORK.md), [TESTING_BEST_PRACTICES.md](./TESTING_BEST_PRACTICES.md)
- [Server README](../server/README.md), [Web dashboard README](../web/README.md)
- [ARCHITECTURE.md](./ARCHITECTURE.md), the ADRs (`adr-*.md`) and [INVARIANTS.md](./INVARIANTS.md)

## Essential URLs (a local server)

Scheme and port follow `server.http` in your config; a config written by `admin init` serves
HTTPS on 8080 with a self-signed certificate (`--cacert certs/server.crt`).

- Health: `https://localhost:8080/health`
- API base: `https://localhost:8080/api/v1/`
- OpenAPI and Swagger UI: `/openapi.yaml`, `/swagger/` (only when `swagger_enabled: true`)
