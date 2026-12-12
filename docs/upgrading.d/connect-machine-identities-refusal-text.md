## Keyorix Connect refuses machine identities with an explicit message

Keyorix Connect reads are gated by the `connect.read` permission at global scope. A machine identity can only hold roles in its own project, so it cannot pass that gate, and Connect is not available to machine identities (CI jobs, agents). This was already the behaviour; the refusal used to say only `Insufficient permissions`. The 403 (REST) and `PermissionDenied` (gRPC) answers of the Connect read routes now say why and what to use instead: a user account or an unrestricted personal access token of a user who holds `connect.read` globally.

If a script matches the exact text `Insufficient permissions` on `GET /api/v1/connect/connectors` or `POST /api/v1/connect/{name}/secret:read`, match the status code (403) instead. Users without `connect.read` get the same new text.
