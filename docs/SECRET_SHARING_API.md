# Secret Sharing API Documentation

## Overview

The Secret Sharing API allows users to securely share secrets with other users or groups while maintaining fine-grained permission control. This document provides comprehensive information about all sharing-related endpoints, request/response formats, and usage examples.

## Authentication

All sharing endpoints require authentication via Bearer token:

```
Authorization: Bearer <your-token>
```

## Base URL

```
https://your-keyorix-instance.com/api/v1
```

## Endpoints

### 1. Share a Secret

Share a secret with a user or group.

**Endpoint:** `POST /secrets/{id}/share`

**Parameters:**
- `id` (path, required): Secret ID to share

**Request Body:**
```json
{
  "recipient_id": 123,
  "is_group": false,
  "permission": "read"
}
```

**Request Fields:**
- `recipient_id` (integer, required): ID of the user or group to share with
- `is_group` (boolean, optional): Whether the recipient is a group (default: false)
- `permission` (string, required): Permission level ("read" or "write")

**Response (201 Created):**
```json
{
  "success": true,
  "message": "Secret shared successfully",
  "data": {
    "id": 456,
    "secret_id": 123,
    "owner_id": 1,
    "recipient_id": 123,
    "is_group": false,
    "permission": "read",
    "created_at": "2025-07-22T10:30:00Z",
    "updated_at": "2025-07-22T10:30:00Z"
  }
}
```

**Error Responses:**
- `400 Bad Request`: Invalid request data
- `403 Forbidden`: Insufficient permissions. `message` says why when the share
  itself is refused: only the owner can share; the owner is not a member of the
  secret's project; or the recipient (user or group) is not a member of it.
- `404 Not Found`: Secret not found
- `409 Conflict`: Share already exists

A share applies only to members of the secret's project. For them, the
effective permission on the secret is the higher of their project role and the
share, with one limit: a `write` share elevates only three actions on that
secret — `PUT /api/v1/secrets/{id}` (value and metadata; not a change to
`expiration`, `clear_expiration` or `max_reads`), `PUT .../tags` and
`PATCH .../description`, and `POST .../rotate` (gRPC: `UpdateSecret`). Every
other `secrets.write` route (suspend, resume, move, rollback,
transfer-ownership, classification, auto-rotate, dependencies, version
comments, share, restore, `/shares/{id}`, project-level bulk routes) answers
`403` for a share-only caller, with `message` "A share on this secret only lets
you update its value and metadata or rotate it. ..." where the gate consulted
the share. A share never grants delete, `secrets.manage` or re-sharing.
Each elevated action is audited as `share_access_elevated` once it succeeds
(action, secret, share id, actor); refusals and failures write nothing. A share
list call (`GET /api/v1/shares`, `/shares/owned`) whose secret names are readable
only through shares writes one `share_access_elevated` row for the call (action
`shares.list`, `count`, up to 50 `elevations` of `secret_id`/`share_id`,
`truncated`), not one row per secret. See the
[user guide](SECRET_SHARING_USER_GUIDE.md#how-a-share-combines-with-a-project-role).

**Transferring a shared secret.** `POST /api/v1/secrets/{id}/transfer-ownership`
(and the bulk `reassign-owner`) moves the secret's shares to the new owner in the
same transaction: afterwards the shares appear in the new owner's
`GET /api/v1/shares/owned` and gRPC `ListUserShares` as their own (`createdBy` is the
new owner), disappear from the previous owner's, and only the new owner can update
them (`PUT /api/v1/shares/{id}` answers `403` for the previous owner). The previous
owner can no longer revoke them either (`DELETE` answers `403`), unless they are an
administrator of the secret's scope (see [Revoke Share](#4-revoke-share)). Recipients, permissions and expiries are untouched. Who originally created a
share is in the audit log (`share_created`), not in `createdBy`.

**Example:**
```bash
curl -X POST "https://api.keyorix.com/api/v1/secrets/123/share" \
  -H "Authorization: Bearer your-token" \
  -H "Content-Type: application/json" \
  -d '{
    "recipient_id": 456,
    "is_group": false,
    "permission": "read"
  }'
```

### 2. List Secret Shares

Get all shares for a specific secret.

**Endpoint:** `GET /secrets/{id}/shares`

**Parameters:**
- `id` (path, required): Secret ID

**Response (200 OK):**
```json
{
  "success": true,
  "data": {
    "shares": [
      {
        "id": 456,
        "secret_id": 123,
        "owner_id": 1,
        "recipient_id": 789,
        "is_group": false,
        "permission": "read",
        "created_at": "2025-07-22T10:30:00Z",
        "updated_at": "2025-07-22T10:30:00Z"
      }
    ]
  }
}
```

`expires_at` is added to a share that has an expiry. The response has no `total`
and no paging; the list is owner-only.

**Example:**
```bash
curl -X GET "https://api.keyorix.com/api/v1/secrets/123/shares" \
  -H "Authorization: Bearer your-token"
```

### 3. Update Share Permission

Update the permission level for an existing share.

**Endpoint:** `PUT /shares/{id}`

**Parameters:**
- `id` (path, required): Share ID

**Request Body:**
```json
{
  "permission": "write"
}
```

**Request Fields:**
- `permission` (string, required): New permission level ("read" or "write")

**Response (200 OK):**
```json
{
  "success": true,
  "message": "Share permission updated successfully",
  "data": {
    "id": 456,
    "secret_id": 123,
    "owner_id": 1,
    "recipient_id": 789,
    "is_group": false,
    "permission": "write",
    "created_at": "2025-07-22T10:30:00Z",
    "updated_at": "2025-07-22T11:00:00Z"
  }
}
```

**Example:**
```bash
curl -X PUT "https://api.keyorix.com/api/v1/shares/456" \
  -H "Authorization: Bearer your-token" \
  -H "Content-Type: application/json" \
  -d '{"permission": "write"}'
```

### 4. Revoke Share

Remove access to a shared secret.

**Endpoint:** `DELETE /shares/{id}`

**Who may revoke:** the secret's owner, while still a member of its project, or an
administrator of the secret's scope: a user who holds both `secrets.write` (the
route's gate) and `secrets.manage` at the secret's project/environment, or an admin
role there (`project_admin`, `system_admin`). A personal access token must itself
allow `secrets.manage` at that scope to use the administrator path; machine
identities cannot use it. An owner who has left the project is refused. The
`share_revoked` / `group_share_revoked` audit entry names who revoked it and, for an
administrator, says it was not the owner. Creating and updating a share stay
owner-only.

**Parameters:**
- `id` (path, required): Share ID

**Response (204 No Content):**
No response body.

**Example:**
```bash
curl -X DELETE "https://api.keyorix.com/api/v1/shares/456" \
  -H "Authorization: Bearer your-token"
```

### 5. List User Shares

Get the shares the current user is part of: shares they received and shares they
own. Needs `secrets.read` at the global scope; a caller without it uses
[`GET /shares/owned`](#10-list-shares-you-created-owner-scoped).

**Endpoint:** `GET /shares`

**Query Parameters** (these four are the only ones the server reads; any other
parameter is ignored, and there is no filter by recipient ID or by permission):
- `secretId` (integer, optional): only shares of this secret. A value that is not
  a number is ignored.
- `recipientType` (string, optional): `user` or `group`. Any other value is ignored.
- `page` (integer, optional): page number (default: 1; a value below 1 is read as 1)
- `pageSize` (integer, optional): items per page (default: 20; accepted 1 to 200,
  any other value is read as 20)

**Response (200 OK):**
```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": 456,
        "secretId": 123,
        "recipientType": "user",
        "recipientId": 789,
        "recipientName": "john.doe",
        "permission": "read",
        "expiresAt": "2026-12-31T23:59:59Z",
        "createdAt": "2026-10-10T10:30:00Z",
        "createdBy": "olga",
        "secretName": "Database Password",
        "projectId": 1,
        "projectName": "payments"
      }
    ],
    "total": 1,
    "page": 1,
    "pageSize": 20,
    "totalPages": 1
  }
}
```

`expiresAt` is absent for a permanent share. `secretName`, `projectId` and
`projectName` are present only when the caller may read the secret. `total` counts
every match before paging. A list over 10000 shares is refused with `422`
`ShareListOverCap`, never truncated.

**Example:**
```bash
curl -X GET "https://api.keyorix.com/api/v1/shares?recipientType=group&page=1&pageSize=10" \
  -H "Authorization: Bearer your-token"
```

### 6. List Shared Secrets

Get all secrets shared with the current user. Needs `secrets.read` at the global scope.

**Endpoint:** `GET /shared-secrets`

**Query Parameters:** none. The handler reads no query parameter: there is no
paging and no filter by permission or owner, and the whole list comes back in one
response.

**Response (200 OK):** `data.secrets` is an array of secret records (the same
fields as a secret in `GET /secrets`; the value is never included). There are no
`total` or paging fields.
```json
{
  "success": true,
  "data": {
    "secrets": [
      {
        "id": 123,
        "project_id": 1,
        "environment_id": 2,
        "name": "Database Password",
        "is_secret": true,
        "type": "password",
        "status": "active",
        "created_by": "admin",
        "owner_id": 1,
        "is_shared": true,
        "created_at": "2025-07-22T10:30:00Z",
        "updated_at": "2025-07-22T10:30:00Z"
      }
    ]
  }
}
```

**Example:**
```bash
curl -X GET "https://api.keyorix.com/api/v1/shared-secrets" \
  -H "Authorization: Bearer your-token"
```

### 7. Remove Self from Share

Allow users to remove themselves from a shared secret.

**Endpoint:** `DELETE /secrets/{id}/self-share`

**Parameters:**
- `id` (path, required): Secret ID

**Response (204 No Content):**
No response body.

**Example:**
```bash
curl -X DELETE "https://api.keyorix.com/api/v1/secrets/123/self-share" \
  -H "Authorization: Bearer your-token"
```

### 8. Search Share Recipients in a Project

Find the users a secret in a project can be shared with. This is what the web
Share dialog uses. It needs only a role in the project that allows sharing, so a
**project-only admin** (`project_admin` of the project, no global role) can find
recipients. `GET /users` needs the global `users.read` permission.

**Endpoint:** `GET /projects/{id}/share-recipients`

**Who may call it:** a caller with `secrets.write` at the project's scope who is a
member of the project (the same rule that lets a secret's owner share it), or a
holder of the global `users.read` permission (global admins keep their access).
Machine identities may not.

**Parameters:**
- `id` (path, required): project ID (the secret's `project_id`)
- `q` (query, optional): case-insensitive prefix of the username, of the display
  name (or of any word in it), or of the email when emails are visible (see
  below). Empty lists every recipient.
- `page` (query, optional, default 1), `page_size` (query, optional, default 20, max 100)

**What it returns:** only **active members** of the project, meaning users who hold
a live role in it directly or through a group, and whose account is not deleted,
deactivated, suspended or deprovisioned. These are exactly the users a share can
go to. Results are ordered by username. Each row has `id`, `username` and
`display_name`. `email` is included, and matched by `q`, only if you hold
`users.read` at the project's scope, which every built-in project role does. A
caller who cannot already see members' emails never gets them here.

**Response (200 OK):**
```json
{
  "success": true,
  "data": {
    "recipients": [
      {"id": 2, "username": "alice", "display_name": "Alice", "email": "alice@example.com"}
    ],
    "total": 1,
    "page": 1,
    "page_size": 20
  }
}
```

**Refusal (403):** every refusal carries the same message, whether or not the
project exists:
```json
{
  "success": false,
  "error": "Forbidden",
  "message": "You can only search for share recipients in a project where you can share secrets: that needs a role in this project that allows sharing (for example project_admin). Ask a project admin to give you a role in the project.",
  "code": 403
}
```

**Example:**
```bash
curl "https://api.keyorix.com/api/v1/projects/7/share-recipients?q=al&page_size=8" \
  -H "Authorization: Bearer your-token"
```

### 9. Effective Access List of a Secret

**Endpoint:** `GET /secrets/{id}/access` (CLI: `keyorix secret access --id N`)

Every user who can read the secret, with their **effective** permission. For a
project member, that is the higher of their role and any active share, so a share
that elevates a role shows as the higher level. `source` names the grant that
gives the permission (`owner`, `role`, `acl`, `direct_share` or
`group_share:<group>`). `grants` lists every grant the user holds, for example
`["role:read", "direct_share:write"]`; a live owner's grant is `owner:owner`. An
owner who is no longer a member of the secret's project has no owner authority and
is not listed as owner. Expired shares, and shares to users who are no longer
project members, grant nothing and are not listed. Holders of a global role (global
admins) have implicit access and are not listed. Two parts of the report follow the
gate of the route that would otherwise show them:

- Project roles (`role:` grants, and members who hold access only through a role)
  appear only if the caller holds `users.read` at the project (the gate of
  `GET /projects/{id}/members`; every built-in project role has it).
- Per-secret ACL holders and `acl:` grants appear only if the caller passes
  `secrets.manage` on the secret (the gate of `GET /secrets/{id}/acl`).

When either part is withheld it is left out and the response is flagged `degraded`
with a `project_members` or `secret_acls` reason, so the list is an under-count,
never presented as complete. A lookup that fails (a group's members, a user's group
memberships, a role or ACL check) degrades the report the same way. No built-in
project role holds `secrets.manage`, so a project member's report is normally
degraded with a `secret_acls` reason. `keyorix secret access` prints
`WARNING: this list is incomplete` with the reasons, and the web panel shows a
"This list is incomplete" banner with them.

The response is `{accessors, total, degraded, degraded_reasons}`.

`grants` holds every share that applies, not only the strongest: a user with a
direct read share and a group write share shows `direct_share:read` and
`group_share:<group>:write`. The share term follows enforcement exactly (direct
shares, group shares through a membership that is global or scoped to the secret's
project, read/write levels only, project members only).

What the report still reveals, by design:

- Without `users.read`, a caller can still tell that a listed share recipient, or
  the owner, is a member of the project: a share to a non-member grants nothing and
  is not listed. The roster gate withholds the list of role holders, not the
  membership of users the caller already sees through a share or ownership.
- Deactivated or suspended accounts that still hold a role, share or ACL are
  listed. Their grants apply again if the account is reactivated, so an access
  review needs to see them. Account status is shown by the user routes, not here.

### 10. List Shares You Created (owner-scoped)

**Endpoint:** `GET /shares/owned`

The list behind the Sharing Management page for a caller who does not hold global
`secrets.read` (which `GET /shares` requires), for example a project-only
`project_admin`. It returns:
- only shares the caller created, and
- only on secrets in projects the caller is a member of now. Removing the caller from a
  project hides their shares in it (it does not revoke them); adding them back shows
  them again.

Received shares are not listed, and global `secrets.read` adds nobody else's shares here.
Access: `secrets.read` at the global scope or in at least one project. Machine identities
are refused. Every refusal is the same `403` with this reason: "You can only list the
shares you created in projects you are a member of: ...". Listing is a read and writes no
audit event, like `GET /shares`.

**Query Parameters:** `secretId`, `recipientType` (`user` or `group`), `page`
(default 1), `pageSize` (default 20, max 200).

**Response (200 OK):**
```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": 456,
        "secretId": 123,
        "recipientType": "user",
        "recipientId": 789,
        "recipientName": "john.doe",
        "permission": "read",
        "createdAt": "2026-10-10T10:30:00Z",
        "createdBy": "olga"
      }
    ],
    "total": 1,
    "page": 1,
    "pageSize": 20,
    "totalPages": 1
  }
}
```

The owner revokes a listed share with `DELETE /shares/{id}` (section 4), which needs
`secrets.write` at the secret's project and the secret's ownership.

## Group Sharing

### Share with Group

To share a secret with a group, set `is_group: true` in the share request:

```json
{
  "recipient_id": 10,
  "is_group": true,
  "permission": "read"
}
```

When sharing with a group:
- All group members automatically gain access
- Permission level applies to all group members
- Adding/removing users from the group automatically grants/revokes access

## Permission Levels

### Read Permission
- View secret metadata (name, type, tags, etc.)
- Access secret value
- View secret versions
- Cannot modify secret content
- Cannot share with others
- Cannot change permissions

### Write Permission
- All read permissions
- Update secret value
- Update secret metadata
- Create new versions
- Cannot delete the secret
- Cannot change sharing permissions (only owner can)

### Owner Permission
- All write permissions
- Delete the secret
- Share with others
- Modify sharing permissions
- Revoke shares
- Transfer ownership (if implemented)

## Error Handling

### Common Error Codes

**400 Bad Request**
```json
{
  "success": false,
  "error": {
    "code": "INVALID_REQUEST",
    "message": "Invalid request data",
    "details": {
      "field": "permission",
      "issue": "must be 'read' or 'write'"
    }
  }
}
```

**401 Unauthorized**
```json
{
  "success": false,
  "error": {
    "code": "UNAUTHORIZED",
    "message": "Authentication required"
  }
}
```

**403 Forbidden**
```json
{
  "success": false,
  "error": {
    "code": "INSUFFICIENT_PERMISSIONS",
    "message": "You don't have permission to perform this action"
  }
}
```

**404 Not Found**
```json
{
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND",
    "message": "Secret not found"
  }
}
```

**409 Conflict**
```json
{
  "success": false,
  "error": {
    "code": "SHARE_EXISTS",
    "message": "Secret is already shared with this user"
  }
}
```

## Rate Limiting

API endpoints are rate limited to prevent abuse:
- **Standard endpoints**: 100 requests per minute per user
- **List endpoints**: 50 requests per minute per user
- **Share creation**: 20 requests per minute per user

Rate limit headers are included in responses:
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1642694400
```

## Pagination

`GET /shares` and `GET /shares/owned` page with `page` and `pageSize` (camelCase).
`GET /shared-secrets` takes no paging parameter and returns the whole list. The
recipient search (`share-recipients`) has its own `page` and `page_size`, described
with it.

**Request:**
```
GET /api/v1/shares?page=2&pageSize=10
```

**Response:**
```json
{
  "success": true,
  "data": {
    "data": [...],
    "total": 45,
    "page": 2,
    "pageSize": 10,
    "totalPages": 5
  }
}
```

## Filtering and Sorting

### Supported Filters

**Shares endpoints (`/shares`, `/shares/owned`):**
- `secretId`: only shares of this secret
- `recipientType`: `user` or `group`

No other endpoint filters, and `/shares` does not filter by permission. A parameter the
server does not read, including the snake_case forms `secret_id` and `recipient_type`,
is ignored and does not narrow the list.

### Sorting

There is no sort parameter: shares come back in the server's order.

## Webhooks

Configure webhooks to receive notifications about sharing events:

### Supported Events
- `share.created`: New share created
- `share.updated`: Share permission updated
- `share.revoked`: Share access revoked
- `share.accessed`: Shared secret accessed

### Webhook Payload Example
```json
{
  "event": "share.created",
  "timestamp": "2025-07-22T10:30:00Z",
  "data": {
    "share_id": 456,
    "secret_id": 123,
    "secret_name": "Database Password",
    "owner_id": 1,
    "recipient_id": 789,
    "permission": "read",
    "is_group": false
  }
}
```

## SDK Examples

### JavaScript/Node.js
```javascript
const KeyorixClient = require('@keyorix/client');

const client = new KeyorixClient({
  baseURL: 'https://api.keyorix.com',
  token: 'your-api-token'
});

// Share a secret
const share = await client.shares.create({
  secretId: 123,
  recipientId: 456,
  permission: 'read'
});

// List shared secrets (no paging: the whole list comes back)
const sharedSecrets = await client.sharedSecrets.list();

// Update share permission
await client.shares.update(share.id, {
  permission: 'write'
});

// Revoke share
await client.shares.delete(share.id);
```

### Python
```python
from keyorix import KeyorixClient

client = KeyorixClient(
    base_url='https://api.keyorix.com',
    token='your-api-token'
)

# Share a secret
share = client.shares.create(
    secret_id=123,
    recipient_id=456,
    permission='read'
)

# List shared secrets (no paging: the whole list comes back)
shared_secrets = client.shared_secrets.list()

# Update share permission
client.shares.update(share['id'], permission='write')

# Revoke share
client.shares.delete(share['id'])
```

### Go
```go
package main

import (
    "github.com/keyorix/go-client"
)

func main() {
    client := keyorix.NewClient(&keyorix.Config{
        BaseURL: "https://api.keyorix.com",
        Token:   "your-api-token",
    })

    // Share a secret
    share, err := client.Shares.Create(&keyorix.ShareRequest{
        SecretID:    123,
        RecipientID: 456,
        Permission:  "read",
    })

    // List shared secrets
    secrets, err := client.SharedSecrets.List(&keyorix.ListOptions{
        Page:     1,
        PageSize: 10,
    })

    // Update share permission
    err = client.Shares.Update(share.ID, &keyorix.UpdateShareRequest{
        Permission: "write",
    })

    // Revoke share
    err = client.Shares.Delete(share.ID)
}
```

## Best Practices

### Security
1. **Principle of Least Privilege**: Grant minimum required permissions
2. **Regular Audits**: Review and audit shares regularly
3. **Time-bound Access**: Consider implementing expiration dates
4. **Monitor Access**: Use audit logs to monitor secret access

### Performance
1. **Pagination**: Use appropriate page sizes for list operations
2. **Filtering**: Apply filters to reduce response sizes
3. **Caching**: Cache frequently accessed share information
4. **Batch Operations**: Group multiple operations when possible

### Error Handling
1. **Retry Logic**: Implement exponential backoff for retries
2. **Graceful Degradation**: Handle API failures gracefully
3. **Logging**: Log all API interactions for debugging
4. **Validation**: Validate input before making API calls

## Changelog

### Version 1.0.0 (2025-07-22)
- Initial release of Secret Sharing API
- Support for user and group sharing
- Permission management (read/write)
- Self-removal functionality
- Comprehensive audit logging