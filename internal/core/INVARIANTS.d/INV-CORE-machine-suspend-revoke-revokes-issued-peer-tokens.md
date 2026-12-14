- **INV-CORE-machine-suspend-revoke-revokes-issued-peer-tokens** Suspending or revoking a
  machine identity (`TransitionMachineIdentity`) revokes, in the same transaction, every token
  a credential of that identity issued for a peer (`issued_by_credential_id`), transitively,
  writes one `machine_identity.token_revoked` row per issuing credential naming the revoked
  ids, and evicts each revoked token from the auth cache after the commit; an error in the
  sweep fails the transition. Re-activating the identity does not revive those tokens. A
  token not descended from the identity's credentials is untouched. Why: a suspended or
  revoked (compromised) machine must not keep acting through the tokens it handed peers,
  the same rule `RevokeMachineToken` and rotation apply to one credential (F-042-1).
  Guard: internal/core `TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens`,
  `TestTransitionMachineIdentity_RevokeCascadesIssuedPeerTokens`,
  `TestTransitionMachineIdentity` (suspend and revoke cache-eviction subtests, the failing
  in-transaction listing subtest),
  `TestConcurrency_IssueMachineToken_RacingIssuerTransition_NoLiveChild` (PostgreSQL).
