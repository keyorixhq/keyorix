### Security
- **Deleting a project revokes the tokens its suspended machine identities issued for other
  machines.** A project soft-delete already suspends the machine identities whose only live
  roles were in that project, but a token one of their credentials had minted for a peer
  machine outside it (or for a peer holding a role in another project) kept
  authenticating. The delete transaction now revokes those tokens, writes a
  `machine_identity.token_revoked` audit row naming the project soft-delete and evicts them
  from the auth cache; if the revocation fails, the delete is rolled back. Restoring the
  project re-activates the identities but not those tokens: issue new ones. Guarded by
  `TestDeleteProject_RevokesPeerTokensIssuedBySuspendedIdentities` (SQLite and PostgreSQL)
  and, for every future path that suspends or revokes a machine identity,
  `TestMachineDisablingPaths_EveryStateWriterSweepsLineage`.
