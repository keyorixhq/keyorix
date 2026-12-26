### Fixed

- `migrate/healthscan-policy.hcl`, the documented Vault token policy, now lets `vault plan-access` / `apply-access` / `audit-access` list a KV v1 mount (`list` on `kv1/*`: replace `kv1` with your v1 mount) and read userpass users (`auth/+/users`, `auth/+/users/+`). `+/metadata/*` never matched a v1 mount, so with the documented policy `plan-access` could not list one and reported every default-convention policy it could hold as unmappable (`cross-mount-scope`). The "could not list" warning now names the stanza for KV v1 as well as KV v2.
