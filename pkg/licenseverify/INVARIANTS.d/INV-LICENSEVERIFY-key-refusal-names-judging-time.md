- **INV-LICENSEVERIFY-key-refusal-names-judging-time** When `EvaluateWithClock` (and so the
  server's `Gate.Status`) refuses a licence because its signing key had expired by the time the
  licence is judged at, and that time is `mark - ClockMarkSkew` or the time floor rather than
  the host clock, the `StateInvalid` reason carries, after the trust error, the same `WARNING`
  a licence judged there carries: the host clock, the mark (with a pointer to
  `keyorix-server admin license-clock-reset`) or the floor, and the time used. A key refused
  by the host clock alone, and every other signature error, keeps its reason unchanged with
  no `WARNING`; the verdict itself is INV-LICENSEVERIFY-signing-key-judged-with-licence and is
  not changed by this. Why: LICENSE-KEYMARK-1 (after SECREVIEW-TAILS-JAN01-1 the key was
  refused at the mark, but the reason only said the key had expired, although the host clock
  said it was in date, with no word of the mark or how to correct a wrong one). Guard:
  `pkg/licenseverify/key_expiry_reason_test.go:TestEvaluateWithClock_KeyExpiryReasonNamesMark`,
  `TestEvaluateWithClock_KeyReasonUnchangedWithoutMark`, `TestGate_KeyExpiredAtMarkRefusedAndNamed`.
  Does NOT cover `Check` (the licence-file reload), which has no mark and whose error is not a
  `Status` reason.
