- **INV-CORE-machine-token-default-lifetime** A machine token issued without a lifetime
  (`expires_in_days` absent or 0, `never_expires` absent or false) expires 90 days after
  issuance; a token that never expires is issued only for an explicit `never_expires` with no
  `expires_in_days`; `never_expires` with `expires_in_days` > 0, a negative value or one above
  36500 is `ErrInvalidInput`. The rule has one source, `MachineTokenExpiresAt`, which both the
  HTTP and the gRPC `IssueMachineToken` handler call, and the `token_issued`/`token_rotated`
  audit rows name the stored lifetime. Why: ADR-030, Amendment 2026-12-24. Guard:
  internal/core `TestMachineTokenExpiresAt`, `TestIssueMachineToken_AuditRowNamesTheLifetime`;
  server/http/handlers `TestIssueMachineToken_HTTP_LifetimeForms`; server/grpc/services
  `TestGRPCIssueMachineToken_NoLifetime_Expires90Days`,
  `TestGRPCIssueMachineToken_ExpiresInDaysBounds`.
