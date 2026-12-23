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

A chain that already reads BROKEN for a reason that is not tampering gets that state made
permanent by its next purge. That covers a retention anchor that is missing (a purge ran while
no checkpoint signing key was configured), one signed under a superseded key, and a chain
that is still in the old hash format. The next purge no longer re-anchors such a chain. It
records a purged break, and from then on only a segment restart (ADR-134) clears it. Before a
purge runs, run `keyorix audit migrate-chain-encoding` on an old-format chain. The server's log lines
for a missing or unverifiable anchor now say this, not that the next purge re-anchors.

Rolling upgrade and rollback: a binary from before this release cannot parse a v4 anchor. If
it runs a purge, it writes an older anchor over the v4 one, and the record of the break is
gone. On PostgreSQL the database refuses that write once a replica of this release has
started: the older purge fails and deletes nothing. Before this release, the database's
anchor trigger refused this release's own v4 write over a v2 anchor; the trigger is
rewritten at every start. An older replica that restarts during the rollout puts back its
own trigger body (no v4 guard) until a replica of this release starts again. Nothing
refuses the older purge on SQLite, or from a binary rolled back after the upgrade. Do not
let a binary from before this release run retention purges against a database this
release has purged.
