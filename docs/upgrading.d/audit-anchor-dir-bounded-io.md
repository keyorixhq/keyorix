## `audit.anchor_publication.dir`: operations on the directory are bounded; `accept-loss` publishes into it

Nothing to do unless the directory is very large or on a slow mount. Only servers with
`audit.anchor_publication.dir` set are affected.

- **Bounds.** A publication or look-up in the directory now gives up after 10 seconds. A read of
  the whole directory (the start-up check, the catch-up at start, every full verification) gives
  up after 10 seconds without progress (the listing or one file does not come back: a hung
  mount) or after 5 minutes in total. Before, a hung NFS mount held the checkpoint lock, and
  every checkpoint writer behind it, for as long as it hung.
- **New start refusal.** At start, a directory that does not answer within those bounds now
  refuses the start (`did not answer the start-up check`, or `the start-up check did not finish`)
  instead of hanging it. At runtime the same condition reads `not_proven` in `audit verify`.
- **Large directories.** The server never prunes the directory, and every read reads every file.
  On local disk 20,000 files read in about 3 seconds; on NFS each file costs several round trips
  (not measured here). At the default `audit_checkpoints.schedule` (24h) that is at most 365
  files a year; at `1h`, 8,760; at `15m`, about 35,000. If a read of the whole directory nears 5
  minutes on your mount, prune it as `docs/configuration.d/audit__anchor_publication__dir.md`
  ("Sizing and retention") describes; the start-up message names that section.
- **`admin audit accept-loss`** now writes one file into the configured directory: the
  checkpoint it signs for the surviving trail, published the way the server publishes. A
  publication failure prints a warning with the `admin audit export-checkpoint` command to run
  and never undoes the acceptance.
