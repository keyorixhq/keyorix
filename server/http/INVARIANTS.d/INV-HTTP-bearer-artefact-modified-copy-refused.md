- **INV-HTTP-bearer-artefact-modified-copy-refused** Every artefact the server issues and later
  accepts as a bearer credential (session token by header and cookie, refresh, personal access
  token, machine token, setup link by GET and by consume, MFA challenge, CSRF token by header and
  cookie) is refused when any byte of it is changed, with the same status and body as an unknown
  value of the same shape, never as 5xx; the original stays usable afterwards. Only a copy the
  transport itself reduces to the original (trailing header whitespace, a decoded path segment or
  JSON string) may be accepted. Why: the formats carry no MAC, so exact lookup is the only
  protection over all bytes; nothing else would notice a verifier that stopped reading the last byte
  or compared a prefix. Guard: `bearer_artefact_oracle_test.go`
  `TestBearerArtefacts_ModifiedCopiesAreRefused` (red proof:
  `TestBearerArtefacts_RedProof_PlantedVerifierIsCaught`, planted in the harness), fuzz target
  `FuzzBearerArtefactMutation`. Not covered: timing, budgets, gRPC, TLS/proxy, SSO/SAML artefacts;
  see `docs/fuzzing/bearer-artefacts.md`.
