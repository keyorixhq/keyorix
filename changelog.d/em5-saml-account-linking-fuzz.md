### Testing
- **New fuzz target `FuzzCompleteSAMLAccountLinking` for the SAML login glue.** It drives `CompleteSAML` with an assertion the harness chose and checks that a session is minted only for an active account the assertion names, from an issued, unexpired login state of the same provider, with InResponseTo bound to the stored request ID. Registered in `scripts/fuzzing/targets.d`.
