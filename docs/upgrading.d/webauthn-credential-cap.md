## Passkeys: at most 20 per account, names at most 64 characters

**What changes.** `POST /api/v1/auth/webauthn/register/begin` and `/finish` now refuse with `409`
("passkey limit reached: delete a passkey before registering another") once an account stores 20
passkeys, disabled (clone-flagged) ones included, and `/finish` refuses with `400` a passkey name
longer than 64 characters after trimming (characters, not bytes; a name is never truncated). The
refusal comes before the password or step-up check and before the registration ceremony is used up.
The limits are fixed (`core.MaxWebAuthnCredentialsPerUser`, `core.MaxWebAuthnCredentialNameRunes`),
not configuration keys.

**What to do.** Nothing for normal use. An account that already holds more than 20 passkeys keeps
all of them and keeps signing in with them; to add another it must first delete passkeys until it
holds fewer than 20. A client that registers passkeys with names over 64 characters must shorten them.
