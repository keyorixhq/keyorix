### Security
- **A suspended or deactivated account can no longer grant a time-bound role (#5293).** `AssignUserRoleWithExpiry` and `AssignGroupRoleWithExpiry` (the JIT grant with `expires_at` and the access-request TTL grant) now refuse an inactive human actor with a permission refusal before they read or write anything, like every other role-grant entry point.
