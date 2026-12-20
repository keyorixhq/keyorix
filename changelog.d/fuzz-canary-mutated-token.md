### Testing
- **The secret-leakage fuzzer also presents a real token with one character changed.** `FuzzCanarySecretLeakage` now sends, besides the revoked PAT and the logged-out session, a live session token whose last character is altered, tracked as a canary, so a 401 that echoes a never-issued near-valid token is seen too.
