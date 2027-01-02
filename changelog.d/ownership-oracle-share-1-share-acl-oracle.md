### Security
- **Sharing a secret and granting a secret ACL no longer reveal which IDs exist.** A caller
  with `secrets.write` but no `secrets.read` in a project was told "Only the secret's owner
  can share it" for an existing secret and "Insufficient permissions" for a missing one, so
  `POST /api/v1/secrets/{id}/share` could enumerate secret IDs; it now gets the same
  `403 Insufficient permissions` for both. A caller who can read the secret still sees the
  owner-only message. `POST /api/v1/secrets/{id}/acl` accepted a soft-deleted user as the
  grantee (HTTP 200 and an ACL row for a user who no longer exists) where an unknown user
  and a non-member got `400`; it now refuses a deleted user like any other non-member.
