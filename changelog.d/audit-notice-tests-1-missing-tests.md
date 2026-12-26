### Testing
- **Three missing tests for the audit integrity notice (ADR-134 D7).** They pin: that the
  notice does not name a closed segment retention purged whole (anchor past, at and before
  the segment's tail row); that the evidence pack is still produced, with its posture degraded
  (`evidence:audit_segments`), when the notice cannot be read; and that `keyorix audit search`
  prints the notice on stderr with stdout unchanged, like `logs` and `export`. Tests only, no
  behaviour change.
