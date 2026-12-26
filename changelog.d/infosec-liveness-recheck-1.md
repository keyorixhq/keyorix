### Security

- A role grant, a dynamic-secret config enable and a break-glass activation now re-check their precondition inside their own write transaction. Before, three races let a write commit after a concurrent restricting decision: an access-request approval (or any project-scoped grant) committing after `DeleteProject`, leaving a grant that `RestoreProject` made live again; enabling a dynamic-secret config after `DeleteProject`, so the config minted credentials again after the restore; and activating break-glass after `RemoveProjectMember`, leaving the removed member with the emergency role. All three now fail: grants and enables with HTTP 409 / gRPC `FailedPrecondition`, break-glass as "not a member of the project". Disabling a config is never gated.

### Changed

- A project- or environment-scoped role grant to a project or environment that does not exist or is deleted is now refused with HTTP 409 / gRPC `FailedPrecondition` ("does not exist or is deleted"). Before, the grant row was written and authorized nothing. This applies to adding a project member, setting a project member's role, granting a role, approving an access request and invitations at such a scope.
