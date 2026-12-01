# Real-shape Vault API fixtures

Golden responses in the JSON shape of Vault's HTTP API, fed through the same
`healthscan` readers and `accessplan` builders `keyorix-migrate vault plan-access`
uses (`realshape_test.go`). The files are **bodies**, not Go literals, so what the
decoder sees is what a server sends: the `request_id` / `lease_id` / `data` /
`wrap_info` / `warnings` / `auth` envelope, `{"errors": [...]}` on 403/404, and
`null` where Vault sends `null`.

## Provenance (read this before trusting a fixture)

The sandbox that produced these has no route to developer.hashicorp.com and no
`vault`/`bao` binary, so nothing here is a capture of a live server written by this
change. Each fixture is one of:

| Source | Fixtures | Version |
|---|---|---|
| Recorded from a live server by an earlier session (`internal/healthscan/fixtures_recorded_test.go`), reused verbatim | the `sys/mounts` entries for `cubbyhole/`, `identity/`, `secret/`, `sys/` and the `token/` entry of `sys/auth`, the envelope fields | Vault 1.15.6 (KV engine v0.16.1) |
| Written from the documented API (sys/policies/acl, sys/auth, auth/approle, auth/kubernetes, auth/userpass, auth/ldap, auth/token roles, KV v1/v2 LIST) | every other file | the API as documented for Vault 1.15 (OpenBao 2.0 documents the same shapes); `selector-only.json` follows the Kubernetes auth plugin that ships with Vault 1.16+ and is the least certain |
| `sys/policies/acl/root.json` | `root` appears in the policy list; the fixture answers 200 with an empty `policy` | verified 2026-12-01: Vault 2.2.2 and OpenBao 2.7.3 answer `GET sys/policies/acl/root` with 200 and `"policy":""` (OpenBao adds `version` and `*_identity_templates` flags) |
| `legacy-policies-field/` | an AppRole role read that carries the pre-`token_*` `policies` field | verified 2026-12-01: a role written with the legacy `policies` parameter is read back by both servers with `policies` AND `token_policies` set to the same list, so a role that only carries `policies` is not something a current server returns |
| `k8s-auth/auth/kubernetes/role/*.json` | the three role reads | verified 2026-12-01 against Vault 2.2.2 and OpenBao 2.7.3: the selector field is `bound_service_account_namespace_selector` (a JSON string, `""` when unset), a selector-only role reads `bound_service_account_namespaces: null`, and no `audience` key is sent. Corrected from the first version, which had `[]` and `"audience":null` |
| 403 and 404 bodies | `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}` and `{"errors":[]}` | verified 2026-12-01: byte-identical on both servers for policy list/read, KV list, AppRole list/read |

The `vaultreal` run kit (`realshape_vaultreal_test.go`, runbook in
`docs/migrate-from-vault.md`, "Validating the access mapping against a real Vault")
seeds the same policies and roles into a real Vault/OpenBao and compares the
planner's grants with what the server itself reports. It passed on 2026-12-01
against Vault 2.2.2 and OpenBao 2.7.3 (dev servers). Files not listed as verified
above are still written from the documentation, not captured. Namespaces
(Vault Enterprise), identity entities/groups, LDAP and token roles were not run.
If a run shows a field spelled differently, fix the fixture here.

## Layout

One directory per scenario. A request path maps to a file: `GET /v1/a/b` reads
`a/b.json`, `LIST /v1/a/b` (sent as `GET ...?list=true`) reads `a/b.list.json`. A
`.403.json` / `.404.json` suffix before the extension (`a/b.list.403.json`) makes the
server answer with that status and body. A missing file is a 404 with
`{"errors":[]}`, Vault's answer for a path with nothing under it. A scenario can be
layered on another (`realShapeScenarios` in the test): the later directory wins for
every route it defines.

| Directory | What it holds |
|---|---|
| `kv2-approle/` | KV v2 `secret/`, the default policy, one policy with `data/` and `metadata/` stanzas, one AppRole role |
| `kv1-mounts/` | KV v1 mounts with `"options":null` and `{"version":"1"}`, a policy on a v1 mount, empty-directory 404s |
| `kv-listing-denied/` | overlay: LIST of a KV mount root answers 403 |
| `policy-list-denied/` | overlay: LIST of `sys/policies/acl` answers 403 |
| `unreadable-deny-policy/` | overlay: a policy attached to the role answers 403 on read |
| `legacy-policies-field/` | overlay: AppRole role with `policies` only |
| `k8s-auth/` | overlay: Kubernetes auth roles (concrete binding, `*`, namespace selector only) |
| `other-auth-methods/` | overlay: userpass user, LDAP group and token role that attach policies |
