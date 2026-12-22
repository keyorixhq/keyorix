### Documentation
- **ADR-134 (audit chain segment restart) and the ADR-029 hash-v3 amendment accepted.** Both
  texts are Accepted (Andrei, 2026-12-22). ADR-029 now holds the row `hash_version` registry
  (3 = row v3, 4 = segment genesis, 5 reserved; any other value and a NULL after any version
  read BROKEN; a value is never reused) and the byte-exact v3 encoding. ADR-134 applies review
  findings F1-F17: record and genesis row in one transaction, one digest over every column of
  every closed-segment row, a plan digest for `--confirm`, retention rules for restarted
  deployments, a state table with one result per state and event, red-first tests, and the
  session order (hash v3 first). "Segment restart" is now kept apart from the #4351 "restart
  anchor". Nothing is built yet.
