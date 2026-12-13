### Security
- **Suspending a machine identity revokes the tokens it issued for other machines.** Its
  own credentials already stopped working on suspend, but a token one of them had issued
  for a peer machine stayed live. The suspend transaction now revokes those tokens
  transitively, writes a `machine_identity.token_revoked` audit row naming them and evicts
  them from the auth cache, as revoking the identity already did. Re-activating the
  identity does not bring them back: issue new ones. Guarded by
  `TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens` and, on PostgreSQL,
  `TestConcurrency_IssueMachineToken_RacingIssuerTransition_NoLiveChild`.
