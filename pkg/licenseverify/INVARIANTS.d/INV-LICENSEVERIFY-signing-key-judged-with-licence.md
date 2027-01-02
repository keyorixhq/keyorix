- **INV-LICENSEVERIFY-signing-key-judged-with-licence** `EvaluateWithClock` (and so the
  server's `Gate.Status` and every CLI caller) judges the licence-signing key's validity end
  at the same time it judges the licence's own dates: the latest of the host clock,
  `mark - ClockMarkSkew` and the time floor (`trust.KeyRegistry.VerifySetAt`), never the
  host clock and the registry's floor alone. A clock set back behind the mark (or below a
  floor the registry was not raised to) therefore never brings back a key that has expired
  by the time the licence is judged at; a key in date at that time keeps granting. Why:
  SECREVIEW-TAILS-JAN01-1 (with a recorded mark past a key's last valid day, a clock set back
  to before that day but after the build floor made the licence signed by the expired key
  grant again, judged at the mark for its own dates only). Guard:
  `pkg/licenseverify/key_expiry_mark_test.go:TestEvaluateWithClock_KeyExpiryJudgedAtMark`,
  `TestEvaluateWithClock_KeyInDateAtMarkStillGrants`, `TestCheck_KeyExpiryUsesRegistryClock`;
  `pkg/trust/verify_set_at_test.go:TestVerifySetAt_JudgedAtLaterTime`. Does NOT cover
  `Check` (the licence-file reload's well-formedness test), which has no mark and judges the
  key at the registry's clock and floor; the swapped-in licence is then judged here.
