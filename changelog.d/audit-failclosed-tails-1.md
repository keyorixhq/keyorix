### Security
- **Deleting a Connect connector's last two ref-grants at once no longer unscopes it without a record (#4968).** Two concurrent deletes each saw the other's grant and both ran as revocations, leaving the connector readable by every principal even when the audit log refused both rows. Each delete now takes a per-connector lock in its transaction; the later one counts again and, as the widening, fails closed on an audit outage.
- **A new anomaly is marked alerted only together with its `security.anomaly_detected` audit row.** A row the audit log refused used to leave the anomaly marked alerted, so it was never announced to the SOC. It now stays unalerted and is announced on the next pass, and the run reports the failure.
- **A failed dynamic-secret lease renewal puts the target back to the old expiry even after the client cancelled (#4970).**

### Fixed
- **A failed step of the soft-delete retention purge reports its own error (#4969).** On PostgreSQL a step whose failure aborted the purge transaction made the other steps and the `data.purged` row fail, and the purge reported "audit unavailable" with nothing removed. Each step now runs in its own savepoint; the other steps still purge and the error names the failed step.
- **The security posture snapshot is written before its audit rows, in the same transaction (#4971).**
