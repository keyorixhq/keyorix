# DSN / URL / host to outbound connection: guard and test coverage (DSNSSRF2)

Scope: every place a user-, tenant- or operator-supplied DSN, URL or host reaches an
outbound connection, which guard stands in front of it, and which test or fuzz target
watches that guard against the classic spelling forms. Follow-up to the K7 DSN SSRF
work (DSN-ECHO-FAMILY-1 and the SSRF guard work are merged).

**This page does not replace** [`docs/security/egress-inventory.md`](../security/egress-inventory.md)
(sites S01 to S33, supplier codes C/O/U/P/H, guard tiers, rebinding targets). That page is kept
complete by `TestEgressSitesAreInventoried`. This page adds what it lacks: `file:line` anchors
of the guard, the scheme allow-list and redirect columns side by side, and a per-site matrix of
the **URL/host spelling forms**, with the tests added by DSNSSRF2. Site ids (S01...)
are the ones of that page.

## How "complete" was established

The site list is not re-derived here. It is the allowlist of the egress guard
(`internal/egressguard`, `TestEgressSitesAreInventoried`), which parses every non-test file of
every module. What this page adds was derived by reading each site's validator and dial hook
(`git grep` for `netutil.`, `validate*URL`, `validate*Host`, `Dialer{`) and checking each
package's tests for each spelling form (the form list is in "Spelling forms" below). A site whose
guard I did not open is marked `not re-read`.

## Inventory

Guard column: **dial** = `netutil.Dialer` resolves, checks EVERY answer, dials the pinned IP
(this is the DNS-rebinding re-check at dial time); tier names as in the egress inventory
(`link-local`, `private`, `webhook` = private except loopback). **scheme** = scheme/host
validator at config or register time. Redirect: refused / same-host / default.

| Site | Supplier | Validator (scheme / host) | Dial guard (tier) | Redirects | Existing fuzz / differential target |
|---|---|---|---|---|---|
| S01 notification webhook/chat `internal/notifychan/secure_transport.go:31` (`validateEndpoint`), `webhook.go:113`, `chat.go:77` | O | https, http only loopback; resolve-and-check `:77` | dial (webhook) | same-host, no downgrade | `FuzzWebhookSSRFGuard`, `FuzzSSRFGuardDifferential`; table `ssrf_matrix_test.go` |
| S03/S04 alert-escalation channels `internal/core/notification_channels.go:425` (`validateWebhookURL`), `alert_escalation.go:259` | P (tenant, **externally supplied**) | https; private tier at create/update | dial (webhook), re-validated per send | refused (`noEscalationRedirect`, `:277`) | `FuzzSSRFGuardDifferential`; tables `notification_channel_ssrf_shapes_test.go`, `alert_escalation_redirect_ssrf_test.go` |
| S05 SIEM `internal/audit/siem/forwarder.go:192` (`newForwarder`, RequireTLS `:216`, dial `:224`) | O | https, http only loopback (parsed hostname) | dial (webhook), seam `dialResolve` | same-host | `FuzzEgressGuardParity`, `FuzzSSRFGuardDifferential` + **new** `endpoint_forms_test.go` |
| S06 RFC 3161 TSA `internal/notary/rfc3161.go:99` | O | scheme only | none | refused | **new** `FuzzValidateTSAURLForms`, `rfc3161_urlforms_test.go` |
| S07 evidence webhook `internal/evidencesink/webhook.go:116`, dial `:85` | O | https, http only loopback | dial (webhook) | same-host | `FuzzEgressGuardParity`, `egress_parity_differential_test.go` |
| S08 evidence object store `internal/evidencesink/objectstore.go:146` | O | http/https, host present | pinned endpoint IP | pinned | none (operator-only, private by design) |
| S09 OIDC discovery `server/wire_sso.go:46` | O | issuer scheme check | dial (link-local) | same-host | `FuzzOIDCDiscoveryTransportEgressParity`, `...ResolverRebinding` |
| S10 SSO code exchange `internal/core/sso.go` | H | token endpoint pinned to issuer host / listed hosts | S09 client | see inventory | `FuzzSSOExchangeTransportEgressParity` |
| S11 OIDC JWKS `internal/oidcverify/oidc_jwks.go:150` (`validateJWKSScheme`), dial `:41` | O | https, http only loopback, **scheme only (no host check)** | dial (link-local) | same-host, 3 hops | `FuzzJWKSTransportEgressParity`, `FuzzJWKSResolverRebinding` + **new** `FuzzValidateJWKSSchemeForms`, `jwks_urlforms_test.go` |
| S12 Vault `internal/connect/vault.go:161` (`validateConnectorURL`), `hardened_client.go:79,113,388` | O (yaml, `server/wire_connect.go`) | http/https + host present; literal link-local refused | dial (link-local) + per-request literal check | refused | `FuzzConnectVaultTransportEgressParity`, `...ResolverRebinding` + **new** `address_forms_test.go` |
| S13 Azure Key Vault `internal/connect/azurekv.go:106` | O | same literal link-local check | dial (link-local) | refused | `FuzzConnectAzureTransportEgressParity`, `azurekv_hostile_fuzz_test.go` + **new** `address_forms_test.go` |
| S14 AWS SM `internal/connect/awssm.go` | O (region) | SDK endpoint rules | dial (link-local) | refused | `FuzzConnectAWSTransportEgressParity` |
| S16 Azure KMS `internal/crypto/azurekms/azurekms.go:221` (`parseKeyID`), `:153` (`validateKeyVaultHost`), dial `:183` | O | https + Key Vault host suffix | dial (private), seam `azureKMSResolve` | default, each hop re-dialed | `FuzzAzureKMSTransportEgressParity`, `...ResolverRebinding` + **new** `keyid_hostile_forms_test.go` |
| S18 Azure Graph `internal/rotation/azure.go:124` | C | constant host | dial (link-local) | refused | `FuzzAzureGraphTransportEgressParity` |
| S20 rotation DB targets `internal/rotation/{postgres,mysql,mongodb,redis}.go` | O (`dsn_env`) | none by design (operator's own DB) | none; MySQL/RESP response bounds | n/a | response-bound fuzzers |
| S21 dynamic-secret admin DSN `internal/dynamic/postgres.go:114`, `mysql.go:244`, `redis.go:212`, `mongodb.go:266`; register-time `internal/netutil/admindsn_host.go:69,93`, called from `internal/core/dynamic_secrets.go:100` | P (**externally supplied**) | host check at register; `redis` refuses unix | dial (private), opt-out `allow_private_network` | n/a | `FuzzAdminDSNHostSSRFGuard`, `FuzzSSRFGuardDifferential`, `FuzzDSNHosts`, `dsn_driver_differential_fuzz_test.go` |
| S22 Kubernetes engine `internal/dynamic/kubernetes.go:347` (dial), `:369` (`validateAPIServerHost`) | P (**externally supplied**) | https + host present | dial (private) | refused | `TestKubernetesEngine_DialGuardAddressClasses`, `FuzzKubernetesAPIServerEgressParity`, `...ResolverRebinding` |
| S25 k8s-sync `internal/k8ssync/config.go:177`, `keyorix_fetcher.go:297` | O | https, http only `localhost` (config) / loopback (runtime) | none | refused | `FuzzValidateKeyorixURL` (seeds **extended**) + **new** `FuzzValidateFetcherBaseURLForms`, `keyorix_urlforms_test.go` |
| S26 operator `operator/internal/keyorix/client.go:208` | P-like (`KeyorixSecret` CR, **externally supplied**) | https + `--allowed-servers` allow-list | none | refused | `FuzzValidateServer`, `validate_baseurl_fuzz_test.go` (operator module, `not re-read` in this pass) |
| S27 CLI `cli/internal/apiclient/*` | U | none (user chooses) | none | refused | `FuzzCLIHostileServer` (`not re-read`) |
| S28 MCP `internal/mcp/keyorix.go:88` | O | https, http only loopback | none | refused | **new** `FuzzValidateKeyorixClientURLForms`, `keyorix_urlforms_test.go` |
| S29 migrate `migrate/internal/{httpsafe,vaultsource,...}` | U | none by design (operator names the source) | none; size cap, redirect refusal | refused | `FuzzVaultSourceHostileWalk` and siblings (`not re-read`) |
| S32 ACME `server/boot_acme.go`, `internal/acmecert` | O | https, no userinfo (`internal/config`) | none | `not re-read` | none re-checked |

Proxy settings: every `http.Transport` that clones `http.DefaultTransport` keeps
`ProxyFromEnvironment` (JWKS `oidc_jwks.go:39` says so on purpose; the Connect transports set
`Proxy` explicitly). With a proxy the dial targets the proxy and the dial guard sees the proxy
address, not the destination. The Connect backends add `targetGuardRoundTripper`
(`hardened_client.go:111`) for a literal link-local request host. SAML: the egress scanner knows `saml.FetchMetadata`, but no non-test file calls it
(`git grep FetchMetadata` over non-test `.go` files finds nothing), so there is no SAML
metadata fetch site to guard. Migrate sources: S29 above.

## Spelling forms

Decimal / octal / hex / short-form IPv4 (`2130706433`, `0177.0.0.1`, `0x7f000001`, `127.1`);
IPv4-mapped, NAT64, IPv4-compatible, 6to4 IPv6; userinfo confusion (`http://127.0.0.1@evil/`,
`http://evil@127.0.0.1/`); trailing dot; mixed-case scheme and host; fragment, query and
backslash tricks; a name that resolves to loopback or link-local through a test resolver
(including non-canonical numeric names, trailing dot, mixed case, and mixed public/private
answer sets).

Coverage before DSNSSRF2, by reading each package's tests and fuzz seeds:

| Form | Had tests/seeds | Had none |
|---|---|---|
| Dial-level IP encodings (mapped, NAT64, compat, 6to4, Teredo, zone) | every dial site of the egress inventory (`egressref`) | n/a |
| All forms, URL text and resolver answers | S01, S03/S04, S07, S21, S24 | |
| Userinfo/fragment/backslash/numeric/trailing-dot/mixed-case **URL text** | S25 (partly: `FuzzValidateKeyorixURL` seeds: userinfo, case, label suffix) | S05, S06, S11, S16, S28, S12/S13 literal check |
| Hostname resolving to disallowed answer in every encoding via a test resolver | S01, S03, S07, S16 (private only), S22 | S05, S12/S13 |

Added by DSNSSRF2 (all test code, no production change):

| File | What it adds |
|---|---|
| `internal/fuzzutil/egressref/hostforms.go` (+ `hostforms_test.go`) | shared corpus, `CheckHTTPSOrLoopbackHTTP`, `FuzzHTTPSOrLoopbackHTTP`; red proof against six planted validators |
| `internal/notary/rfc3161_urlforms_test.go`, `..._fuzz_test.go` | S06 table + fuzz |
| `internal/mcp/keyorix_urlforms_test.go`, `..._fuzz_test.go` | S28 table + fuzz |
| `internal/k8ssync/keyorix_urlforms_test.go`, `fetcher_url_fuzz_test.go`, seeds in `validate_keyorix_url_fuzz_test.go` | S25 tables, one new fuzz target, existing target seeded |
| `internal/oidcverify/jwks_urlforms_test.go`, `..._fuzz_test.go` | S11 table, fuzz, host-less effect test |
| `internal/crypto/azurekms/keyid_hostile_forms_test.go` | S16 key-id forms (with planted-validator red proof) and resolver-answer encodings |
| `internal/connect/address_forms_test.go` | S12/S13 URL confusion around a literal link-local host; name-to-link-local answer encodings through a resolver seam on a copy of `connectGuardedDialer()` |
| `internal/audit/siem/endpoint_forms_test.go` | S05 plaintext-only-to-loopback across forms; resolver-answer encodings |

## Findings

None is a VULNERABILITY or CANDIDATE. All suppliers touched are `O` (operator config) unless
stated; nothing added here is a tenant-reachable path.

1. **HARDENING, `internal/oidcverify/oidc_jwks.go:150`.** `validateJWKSScheme` checks the
   scheme only, so `https:127.0.0.1`, `https:///x` and `https://user@/x` are accepted at
   construction. Effect checked, not the return value: `TestJWKSResolver_HostlessHTTPSNeverDials`
   shows the fetch fails with zero dial attempts. Reachability: `jwks_uri` comes from
   `oidc.issuers[].jwks_uri` in the config file (`internal/config/config_auth.go:28`) into
   `NewHTTPJWKSResolver` (`oidc_jwks.go:107`); operator only, no network effect. Proposal
   (issue-ready, TODO-ISSUE): add `u.Host == ""` to `validateJWKSScheme` so a typo fails at
   config load rather than at first token. Replayed 3 times (`-count=3`), same result.
2. **HARDENING (documented limitation), `internal/connect/hardened_client.go:111` and `:388`.**
   The two literal link-local checks use `net.ParseIP`, which does not parse the decimal, hex,
   octal or short spellings of 169.254.169.254 (`2852039166`, `0xa9fea9fe`,
   `0251.0376.0251.0376`, `169.254.43518`). Without a proxy those names reach the dial guard,
   which checks the resolved answer (`TestConnectGuardedDialer_NameResolvingToLinkLocalEncodings`
   with a stub resolver; on this host's Go resolver they do not resolve at all, probed once).
   With a proxy configured the proxy, not this process, would resolve them; the code comment at
   `targetGuardRoundTripper` already states that a hostname is not caught in that case.
   Supplier `O` (yaml `connect.connectors[].address`, wired by `server/wire_connect.go`), so
   not a tenant path. No test asserts this gap as expected behaviour. Proposal: parse the
   legacy IPv4 spellings in `targetGuardRoundTripper` (inet_aton rules) or refuse an
   all-numeric / `0x` host outright. TODO-ISSUE.
3. **EXPECTED-DIFFERENCE, `internal/audit/siem/forwarder.go:215`.** A SIEM endpoint that
   `url.Parse` rejects skips the construction-time TLS check on purpose (comment at
   `forwarder.go:209`). `TestNewForwarder_PlaintextOnlyToLoopbackAcrossURLForms` asserts the effect: such an endpoint's
   `send` fails and the resolver is never called.

Every form tried was handled by the guards as expected.

## What the oracles do NOT verify

- `CheckHTTPSOrLoopbackHTTP` / `FuzzHTTPSOrLoopbackHTTP`: only "nothing unsafe is accepted" for
  the validator's own text-level decision. Not that the accepted https host is later dialed
  under a guard; not any loopback spelling being accepted (sites differ: S25 config takes only
  the name `localhost`); not what the site does after validation. The oracle uses `net/url`,
  the same parser the Go HTTP client uses, so a parser differential against a non-Go consumer
  (a proxy, a browser) is out of scope.
- Resolver-answer tables: a stub resolver, not DNS, not the cgo/libc resolver, not
  `/etc/hosts`, not a proxy that resolves for us. "Refused" is read from the guard's own error
  text with a pre-cancelled context, so no socket is opened; a refusal for a different reason
  that happens to contain the same text would pass.
- Red proof is by planted validators inside the test packages (accept-all, refuse-all, raw
  prefix, raw substring, text-before-slash, no embedded-IPv4 decode), not by mutating the
  production validators; the repo rules forbid a production edit without the coordinator. The
  azurekms, connect and egressref oracles carry a planted-validator self-test. The siem
  tests have none of their own: they rely on the same corpus, and on the resolver-table
  assertions both directions (refuse and permit rows).
- Not re-read in this pass: S26, S27, S29, S32 and the Postgres/MySQL/Redis/Mongo
  dial sites' own parsers (the DSN parsers are covered by the existing DSN targets).
