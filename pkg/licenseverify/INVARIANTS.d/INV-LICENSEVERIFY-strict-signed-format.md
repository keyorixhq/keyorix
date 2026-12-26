- **INV-LICENSEVERIFY-strict-signed-format** A token is `base64url(payload).base64url(signature set)`.
  The payload must carry `"format": 1` and is decoded strictly: another format, no format, an
  unknown field (the old `key_id` included), a repeated field, a case-folded name, trailing data
  or a missing `licensee`, `issued_at` or `not_after` is `StateInvalid` and grants nothing. The
  signature set follows `pkg/trust` `VerifySet`: a signature naming an algorithm this binary does
  not implement refuses the whole token, a bad signature or an algorithm mismatch by a trusted key
  refuses it even beside a valid one, a signature by an untrusted or expired key counts for
  nothing, and at least one signature must verify. The algorithm that runs is the trusted key's,
  never the one named in the token. Why: INFOSEC-SIGN-FORMAT-1 (FABLE-INFOSEC-SUPPLY-1 D3 a).
  Guard: `pkg/licenseverify/signed_format_test.go:TestEvaluate_PayloadFormatIsStrict`,
  `TestEvaluate_SignatureSetPolicy`, `format_wire_test.go:TestEvaluate_StrictPayloadOnTheWire`,
  `pkg/trust/sigset_test.go:TestVerifySet_AlgorithmComesFromTheKey`,
  `TestVerifySet_OneOfTwoSignatures`, `TestParseSignatureSet_IsStrict`.
