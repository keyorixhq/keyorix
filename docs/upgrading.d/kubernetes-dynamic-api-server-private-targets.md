## Kubernetes dynamic secrets refuse a private `api_server` unless you allow it

A Kubernetes dynamic-secret config with an explicit `api_server` now goes through the same
dial-time address guard as the PostgreSQL, MySQL, MongoDB and Redis engines. If the host is, or
resolves to, a private or link-local address, issuing a credential fails with
`netutil: refusing to dial disallowed address <ip>` or `netutil: host "<name>" resolves to
disallowed address <ip>; refusing to dial`. Before, the engine ignored the setting and reached it.

What to do, if your cluster's API server is on a private address (the usual on-premises case):
set `dynamic_secrets.insecure_allow_private_network_dynamic_secret_targets: true` in `keyorix.yaml`
(its older name `dynamic_secrets.allow_private_network_targets` is a deprecated alias) and restart.
That restores the old behaviour for every dynamic-secret engine, so set it only if you already
accept private targets for the database engines. The in-cluster API address (no `api_server` set) is not
affected. A cluster on a public address needs nothing.

Check after the upgrade: issue one lease from each Kubernetes dynamic secret you use.
