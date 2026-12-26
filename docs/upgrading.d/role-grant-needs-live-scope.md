## A role grant at a missing or deleted project or environment is refused

A project- or environment-scoped role grant now needs the project, and the environment when
one is given, to exist and not be deleted at the moment the grant commits. Otherwise the
server refuses it with HTTP 409 (gRPC `FailedPrecondition`) and writes nothing. This covers
adding a project member, changing a member's role, granting a role directly, approving an
access request and accepting an invitation at such a scope. Before this release the grant
row was written and authorized nothing until the project was restored, when it became live
with no one deciding it again.

Global grants are not affected. If an automation granted roles at project ids it had not
created yet, create the project first.

Enabling a dynamic-secret config under a deleted project was already refused; it is now also
refused when the delete commits while the enable is in flight. Disabling is never refused.
