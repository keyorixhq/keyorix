- **INV-MW-rejected-token-never-echoed** A refused bearer credential never appears in the
  refusal: not in the 401 body, a response header or the server log, on the
  validation-failure path or the negative-cache hit. Why: a revoked or logged-out token is
  still a credential somebody held, and an oracle-health plant that echoed it went unseen
  while the fuzzer's rejected token was a fixed string. Guard:
  `server/http/canary_secret_leakage_fuzz_test.go:FuzzCanarySecretLeakage` (revoked PAT,
  logged-out session and a live session with one character changed, all as canaries;
  oracle-health entry `http-canary-invalid-token-echoed`).
  Not covered: a partial echo of the token, machine tokens, OIDC JWTs, cookie-presented
  credentials.
