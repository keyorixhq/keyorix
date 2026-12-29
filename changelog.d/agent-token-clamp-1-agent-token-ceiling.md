### Security

- Agent identity tokens now expire within 90 days. Issuing or rotating a token for a machine
  identity of type `agent` with `never_expires` or more than 90 days is refused (400 /
  `InvalidArgument`). Agent tokens stored before the upgrade with no expiry or a later one are
  lowered to 90 days after their creation at server start, one
  `machine_identity.token_lifetime_capped` audit event each, so a token older than 90 days stops
  authenticating. Re-issue agent tokens before upgrading; see the upgrade note.
