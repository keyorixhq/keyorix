## `admin restore` and `admin audit accept-loss` read `audit.anchor_publication.dir`

Before: both commands read anchor directories only when they were passed with `--anchor-dir`. A
restore of an archive behind the configured directory's newest anchor succeeded without the flag.

Now: both commands read the configured `audit.anchor_publication.dir` whether or not
`--anchor-dir` is given (ADR-129 §5.1). `--anchor-dir` adds directories and does not replace the
configured one. What you will see:

- A restore of an archive behind the newest anchor in the configured directory is refused,
  naming the anchor file. To roll back on purpose, pass `--allow-rollback` and then run
  `admin audit accept-loss --first-broken-id <the anchor's head id>` before servers write new
  audit rows.
- A configured directory that is missing or unreadable on the host that runs the command refuses
  the command and names the setting. Mount the directory, or run the command with the config of
  a host that has it.
- A configured directory that is empty while the trail (for a restore, the archive's) records
  `system.audit_anchor_publication_enabled` refuses: anchor publication was on, so the anchors
  were removed or the wrong directory is mounted. Copy the anchor files back first.
- `--anchor-dir ""` is refused. Until now it read the working directory.

Nothing changes when `audit.anchor_publication.dir` is not set.
