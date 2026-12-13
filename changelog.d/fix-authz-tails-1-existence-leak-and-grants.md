### Changed

- Keyorix Connect read routes (`GET /api/v1/connect/connectors`, `POST /api/v1/connect/{name}/secret:read`, and the gRPC `ConnectService` read RPCs) now explain their refusal: Connect needs `connect.read` at global scope, and a machine identity can only hold roles in its own project, so machine identities cannot use Connect. The decision is unchanged; only the 403 / `PermissionDenied` text is new. (F-082-1)

### Testing

- `TestConnectRoutes_MachineIdentityRefusedWithExplanation` (server/http) and `TestConnectService_MachineWithProjectConnectRead_RefusedWithExplanation` (server/grpc/services).
