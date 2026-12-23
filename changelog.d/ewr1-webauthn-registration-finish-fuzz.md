### Testing
- **New fuzz target `FuzzFinishWebAuthnRegistration`** checks the passkey-registration finish against a model: a credential is stored only for the session's user, after re-authentication, from an unexpired, unused ceremony row issued to that user, never twice and never for two users. Ten planted mutants prove the oracle.
