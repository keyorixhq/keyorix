## REST and CLI answers that changed status or exit code

None of these changes what a caller may do; they change what a client sees. Check any script or
integration that matches on the old status.

| Request | Before | Now |
|---|---|---|
| Create a rejection-reason template, secret template, folder or alert escalation policy whose name exists; rename a secret template, group, notification channel or escalation policy onto a taken name; restore a deleted group, secret or project whose name a live one now has | `500` | `409`, body `{"success":false,"error":"ConflictError",...}` |
| `GET /api/v1/secrets/by-name` for an expired secret | `500` | `409 SecretExpired` (as `GET /secrets/{id}`) |
| `POST /api/v1/secrets/{id}/share` and `GET /api/v1/secrets/{id}/shares` for an expired secret (gRPC `ShareSecret`, `ListSecretShares`) | `500` (gRPC `Internal`) | `404` (`NotFound`), the same as an absent secret |
| A permission check hits a PostgreSQL disk error (SQLSTATE class 58) | `403 Insufficient permissions`, audited as a denial | `503`, retry |
| `POST /api/v1/secrets/{id}/transfer-ownership` by a machine identity; when the acting account cannot be read | `400`; (new check) | `403`; `503`, retry |
| `PUT /api/v1/secret-access-requests/{id}` by a refused actor | `500` | `403` |
| `POST /api/v1/connect/{name}/secret:read` and gRPC `ReadSecret` for a suspended account, or a failed account read | `502` (`Internal`) | `403` (`PermissionDenied`), `503` (`Unavailable`) |
| Create a secret with a tag holding a control character, NUL or invalid UTF-8 | `201`, secret left untagged (PostgreSQL) | validation error; fix the tag and resend |
| `POST /api/v1/projects/{id}/secrets/bulk-rotate` | failed items carry only `error` | each failed item also carries `code` (for example `audit_unavailable`, `permission_denied`); branch on `code`, not on the message |
| `keyorix user create`, `user update`, `invite send`, `system init` with an email the client would rewrite (`"a b"@example.com`, `Name <addr>`) | request sent with a changed address | usage error naming the flag, exit 2, nothing sent |
| `keyorix secret delete --id` when the lookup is refused or the secret is absent | `secret not found: %!w(<nil>)`, exit 1 | the server's message, exit 4 (permission denied) or 5 (not found) |
| `GET /.well-known/security.txt` and `/security.txt` on the server and the web image | the dashboard page, or `403` | `404` |
