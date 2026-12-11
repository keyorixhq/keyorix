### Testing
- **The secret-leakage fuzzer now notices an echoed rejected token.** `FuzzCanarySecretLeakage` presents a revoked PAT and a logged-out session, both tracked as canaries, where it used to send a fixed garbage string; new oracle-health entry `http-canary-invalid-token-echoed`.
