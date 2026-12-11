### Testing

- Guards: a personal access token's scope is immutable (no route under `/api/v1/auth/tokens` other than GET, POST and DELETE, no PAT storage method or core write that rewrites a token's scopes, project/environment scope or allowed CIDRs), and every non-test caller of `CreateRoleWithScope` sits behind an actor ceiling in a classified transport (REST or gRPC). Both report-only on pull requests until their first green nightly on main.
