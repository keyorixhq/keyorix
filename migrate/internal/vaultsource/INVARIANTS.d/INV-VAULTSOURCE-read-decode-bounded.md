- **INV-VAULTSOURCE-read-decode-bounded** `vaultsource.Client.read` decodes a secret READ answer
  only if it is at most `maxResponseBytes` (10 MiB) long and holds at most `maxSecretTokens`
  (100,000) JSON tokens; otherwise the leaf is reported as `Skipped` with a reason that names
  the limit and carries no server bytes, and nothing is imported. The count reads the syntax
  `encoding/json` accepts (duplicate names, invalid UTF-8) and fails closed: an answer it cannot
  read to the end of one complete value is a read error that carries no server bytes, never a
  pass. A JSON string value counts as
  one token whatever its length, so a large legitimate secret (Vault's default 1 MiB entry, or
  up to the 10 MiB read cap) still imports at a cost linear in its size. Why: field values decode
  into `map[string]any` and every field becomes an `Entry`, so the cost follows the token count,
  not the byte count: a 7.5MB answer of deeply nested values allocated about 520MB (462MB live at
  once) and one of 540,000 tiny fields about 400MB, against about 46MB for a plain string value of
  the same size. Guard: `TestWalk_NestedSecretValueDecodeBounded`,
  `TestWalk_ManyFieldsSecretDecodeBounded`, `TestWalk_OversizedReadIsSkippedNamingLimit`,
  `TestWalk_SyntaxDivergenceDoesNotLiftTokenBound`, `TestWalk_InvalidJSONReadIsAnError`,
  `TestWalk_LargeLegitimateSecretImports` and `TestWithinTokenLimit` (vault_decode_bound_test.go,
  vault_token_limit_test.go); `FuzzVaultSourceHostileWalk`'s O4 bounded-work oracle with the
  committed input `o4-nested-value-amplification`.
