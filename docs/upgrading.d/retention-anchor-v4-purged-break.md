## A retention purge on a broken audit chain keeps the break (v4 retention anchor)

Nothing changes for a healthy audit chain. Its purges write the same retention anchor as
before, and it keeps reading VALID.

If the chain does not verify when a retention purge runs, and the purge removes the broken
rows, the purge still runs. The anchor it signs now records the break in a new v4 layout.
From then on, the server (`GET /api/v1/audit/verify`, the compliance posture) and
`admin verify-audit` read BROKEN and name the first broken row. Before this release they
read VALID once the purge had removed the evidence. Later purges and `rotate-kek` /
`migrate-provider` keep the record. Another purge does not clear it; only a segment
restart (ADR-134) will.

Downgrade: a binary from before this release cannot read a v4 anchor. It ignores it and
reads the chain BROKEN from genesis. The exception is a trail where every row was purged
and no checkpoint was ever written: that reads VALID online and INDETERMINATE in
`admin verify-audit`, the verdict such a trail got before this release.
