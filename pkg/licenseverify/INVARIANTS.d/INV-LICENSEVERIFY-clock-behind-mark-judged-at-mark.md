- **INV-LICENSEVERIFY-clock-behind-mark-judged-at-mark** `EvaluateWithClockMark` with a
  non-zero mark and a clock more than `ClockMarkSkew` (24 h, `issuedAtSkew`) behind it
  judges the licence at `mark - ClockMarkSkew` instead of the clock (`issued_at` and expiry
  alike) and appends a `WARNING` naming the clock, the mark and that time to the reason.
  That time is later than the clock, so the verdict never grants where `Evaluate` at
  `mark - ClockMarkSkew` does not: a licence expired there stays expired however far the
  clock was set back, and one in date there keeps its state (LICENSE-CLOCK-FIX-1, N1 (b);
  before, every licence read `StateInvalid`, so one replica with a fast clock switched off an
  in-date licence everywhere). A clock within 24 h of the mark, or ahead of it, is judged at
  the clock with no warning; a zero mark gives exactly `Evaluate`'s state and reason, so a
  caller with no mark (the CLI, a server whose storage could not be read) never grants more
  or less than before. Why: #5820 (a host clock set back after `issued_at` revived an
  expired licence), FABLE-INFOSEC-LICENSE-1 F1. Guard:
  `pkg/licenseverify/clock_mark_test.go:TestEvaluateWithClockMark_ClockSetBackAfterMarkDegrades`,
  `TestEvaluateWithClockMark_InDateLicenceJudgedAtMark`,
  `TestEvaluateWithClockMark_NeverRevivesAnExpiredLicence`,
  `TestEvaluateWithClockMark_SkewWithinADayIsTolerated`,
  `TestEvaluateWithClockMark_ZeroMarkIsEvaluate`. Does NOT judge how the mark is kept
  (that is INV-LICENSE-clock-mark-only-rises in `internal/license`).
