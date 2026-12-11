### Security

- A time-bound group role grant (`POST /api/v1/groups/{id}/roles` with `expires_at`) for a group id that does not exist, or for a soft-deleted group, is now refused with `404 group not found` and stores nothing. Before, the grant and its audit row were written, and a group later created or restored with that id inherited the role. The permanent grant already refused this. (F-GRANT-1)

### Changed

- Keyorix Connect read routes (`GET /api/v1/connect/connectors`, `POST /api/v1/connect/{name}/secret:read`, and the gRPC `ConnectService` read RPCs) now explain their refusal: Connect needs `connect.read` at global scope, and a machine identity can only hold roles in its own project, so machine identities cannot use Connect. The decision is unchanged; only the 403 / `PermissionDenied` text is new. (F-082-1)

### Testing

- `TestAssignGroupRoleWithExpiry_RefusesMissingOrDeletedGroup` (internal/core), `TestConnectRoutes_MachineIdentityRefusedWithExplanation` (server/http) and `TestConnectService_MachineWithProjectConnectRead_RefusedWithExplanation` (server/grpc/services). `TestNamedLockOverlap_RestoreGroup_CeilingSeesConcurrentAdminGrant` now injects its concurrent grant through storage, since core no longer accepts a grant to a soft-deleted group.
