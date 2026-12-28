### Testing
- **Authorization statements S8, S14, P5, P7, P9 and P18 now have tests, and seven more authorization statements (S5, S7, S8, S24, S25, S26, S39) have conformance rows.** New tests pin: project MFA exempts PAT and machine tokens but not a session without a second factor (S8), `connect.read` is held only by `admin` and `system_admin` (S14), every membership and account-state transition writes its audit event (P5, P18), and a machine identity has no password, MFA or invitee field (P7, P9). No behaviour changed.

### Documentation
- **Corrected ADR text that no longer matched the code.** ADR-031 (an OIDC binding needs global admin authority), ADR-037 (changing `require_mfa` needs `roles.assign`), ADR-042 (the impersonation-session test note), ADR-082 (the `POST /connect/{name}/secret:read` route, the refused platform ref-grant, a machine identity can no longer hold a global role) and ADR-085 (the removed proxy tier). No decision or status changed.
