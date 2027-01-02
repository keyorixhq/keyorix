- **INV-CORE-sso-default-role-admin-tier-refused-at-start** An enabled SSO provider with
  `auto_provision: true` never starts with an administrator-tier `default_role`, and
  "administrator-tier" means exactly what the `group_role_map` refusal at sign-in means:
  `idpAutoGrantEscalationVerdict` (authz.go). `SSODefaultRoleIsAdminTier` (sso.go) resolves the
  role (empty means `system_viewer`, as `provisionSSOUser` resolves it) and returns that
  verdict; the server wiring step `wireSSODefaultRoleRefusal` (server/wire_sso_default_role.go)
  calls it for every auto-provisioning provider and aborts boot on an admin-tier role or on a
  failed lookup (fail closed). `config.Validate` refuses the canonical names earlier without a
  database, from `config.SSOAdminTierRoleNames`, which must equal `adminRoleNames`. Providers
  with `auto_provision: false` and a disabled `sso` section grant nothing and are not checked.
  Why: #6526 (every JIT account of such a provider was an administrator). Guard:
  `sso_default_role_admin_tier_test.go` `TestSSODefaultRoleIsAdminTier_SameVerdictAsGroupRoleMapAtLogin`
  (drives `reconcileSSORoles` and the start-up helper over bypass, `roles.assign`, canonical and
  ordinary roles; refused at login <=> refused at start),
  `TestSSOAdminTierRoleNames_EqualCoreAdminRoleNames`,
  `TestSSODefaultRoleIsAdminTier_LookupFailureIsAnError`;
  `server/wire_sso_default_role_test.go` (`TestWireSSODefaultRoleRefusal_RefusesCustomAdminTierRole`,
  `TestWireSSODefaultRoleRefusal_IsAStep`, and `wire_sso_default_role_boot_test.go` `TestBoot_SSODefaultRoleAdminTier_RefusesToStart` on the real binary); `internal/config/sso_default_role_admin_tier_test.go`.
  Not covered: a custom role that becomes administrator-tier after start-up is not re-checked
  when `provisionSSOUser` grants `default_role` at sign-in (leftover of SSO-DEFAULT-ROLE-REFUSE-1).
