- **INV-CORE-connect-read-row-before-value** `ReadFederatedSecret` returns a federated
  value only after its `connect.secret_read` success row is durably recorded. When the
  audit log refuses the row, the read fails with `ErrMutationAuditUnavailable` and an
  empty value (REST `503 audit_unavailable`, gRPC `Unavailable`), and the error text
  never carries the value. The upstream fetch has already happened by then, so the row
  is not owed: no value left Keyorix. Guard:
  `TestReadFederatedSecret_SuccessRowIsPartOfTheDisclosure` (`internal/core`, SQLite and
  PostgreSQL), `TestConnectRead_AuditRowRefused_WithholdsTheValue` and
  `TestConnectRead_AuditUp_ReturnsTheValueWithOneRow` (`server/faultops`), and the
  transport mapping guards over `audit_unavailable_reaching_methods.txt`.
