- **INV-LICENSEVERIFY-clock-behind-mark-grants-nothing** `EvaluateWithClockMark` with a
  non-zero mark and a clock more than `ClockMarkSkew` (24 h, `issuedAtSkew`) behind it
  returns `StateInvalid` with its own reason, for every otherwise-granting licence (expired
  ones revived by the rollback and in-date ones alike); a clock within 24 h of the mark, or
  ahead of it, is not affected; a zero mark gives exactly `Evaluate`'s state and reason, so
  a caller with no mark (the CLI, a server whose storage could not be read) never grants
  more or less than before. Why: #5820 (a host clock set back after `issued_at` revived an
  expired licence). Guard:
  `pkg/licenseverify/clock_mark_test.go:TestEvaluateWithClockMark_ClockSetBackAfterMarkDegrades`,
  `TestEvaluateWithClockMark_SkewWithinADayIsTolerated`,
  `TestEvaluateWithClockMark_ZeroMarkIsEvaluate`. Does NOT judge how the mark is kept
  (that is INV-LICENSE-clock-mark-only-rises in `internal/license`).
