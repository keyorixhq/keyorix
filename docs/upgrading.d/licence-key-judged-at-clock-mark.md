## Licence: the signing key is judged at the clock mark, and a refusal says so

No action is needed on a host whose clock is right. This note corrects two statements in
[licence-clock.md](../operator/licence-clock.md), which will be updated when the notes are
folded in.

- **"Signing keys with a last valid day" said the key is judged at the later of the host clock
  and the time floor.** Since SECREVIEW-TAILS-JAN01-1 the server judges the licence-signing key
  at the same time as the licence: the latest of the host clock, the recorded clock mark less a
  day and the time floor. A clock set back behind the mark no longer keeps trusting a key that
  had run out by the mark. A key in date at that time keeps granting. The CLI
  (`license status`, `license install`) has no mark and still judges by the host clock;
  `bundle import` and `bundle verify` judge at the host clock and their time floor.
- **A refusal now names the mark.** Before, such a licence read `invalid` with only
  `signature: trust: trusted key is past its validity end: key-id ... was trusted until the end
  of <day> UTC (judged at <time>, the time the signed content is judged at: ...)`. Now the reason
  goes on with the same warning a licence judged at the mark carries:
  `WARNING: this host's clock (...) is more than a day behind the latest time this deployment has
  recorded (...)`, the time used and `keyorix-server admin license-clock-reset`. At the floor it
  names the floor. Action: correct the host clock. If the recorded time itself is wrong (a clock
  that once ran ahead), lower it with `license-clock-reset` as described in licence-clock.md.
  If the key really ran out, install a release that trusts its successor.

**What "ineffective for an operator without database write access" covers now.** Setting the
host clock back more than a day behind the mark revives neither an expired licence nor a licence
signed by an expired key. It does not stop:

- a clock set back by less than a day: it is judged at the host clock, so a licence or key that
  ran out within the last day before the mark still grants until the clock catches up;
- anyone who can write the database: they can delete or lower the mark. After a restart the
  licence and its key are then judged at the later of the clock and the time floor (the build
  date of the server binary, or the release date of a later verified update bundle) only;
- root on the host, an older backup restored offline, a server killed within 10 seconds of every
  start, time spent suspended and a slowed kernel clock. These are the limits listed under
  "Faults, restores and limits" in licence-clock.md, and they apply to the key as they do to the
  licence.

The mark is not a tamper-proof clock.
