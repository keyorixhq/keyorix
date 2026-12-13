# Closing a security fix; confirming an ADR-claimed property

Moved verbatim from CLAUDE.md, sections "Closing a security fix" and "Closing/confirming an ADR-claimed security property (not an incident)".

## Closing a security fix

- Add a file to `docs/security-closures.d/<claim_id>.tsv` (one row: claim id,
  package, proving test, **verification**, commit, **issue** — see
  `docs/security-closures.d/README.md`)
  and commit just that file. `docs/security-closures.tsv` is a generated,
  gitignored build artifact (never commit it): `scripts/check-closures.sh`
  builds it from the fragments on every run, and CI runs
  `scripts/gen-security-closures-tsv.sh --check` to validate the fragments.
  Added 2026-09-28 (C1) so two closure PRs open at once no longer conflict on one
  shared file. `scripts/check-closures.sh` fails the build if the named test
  does not exist, or does not produce a `--- PASS` line in the environment its
  `verification` column claims. Verify by test, never by commit — this repo
  squash-merges.
- `verification` is `default-ci` (runs and passes with no special environment
  — a skip is always a failure), `pg-gated` (needs `KEYORIX_TEST_PG_DSN`, e.g.
  a cross-replica race only real Postgres can demonstrate — a skip is
  expected and NOT a failure when the checker itself has no DSN, but IS one
  the moment it does; `.github/workflows/ci.yml`'s `closures-pg` job (until
  2026-10-25 a step of the `test-suite` `core-1` leg) is the one job that actually proves these), or `manual` (no automated
  test can exist — `note` must cite a specific artefact; this is an escape
  hatch, not a shortcut, and CI cannot verify it). Added 2026-09-08 after
  #1646 and #1780 — both real, both Postgres-race closures — sat with no row
  for the same reason each time: their proving test could only skip in a
  DSN-less run, and the checker treated a skip as a failure unconditionally,
  so a row could not be added without either breaking CI or weakening the
  check for every other claim. See `scripts/check-closures.sh`'s own header
  for the full reasoning, and its `--self-test` for the calibration cases
  (red AND green) that prove this doesn't silently accept an unproven claim.
- `issue` is the GitHub issue number this closes, or `-` when there isn't a
  single corresponding one. `scripts/report-unlisted-security-issues.sh`
  cross-references closed issues carrying the `security` label against this
  column, as an informational CI step — it never fails the build and never
  should: the label is empirically unreliable (confirmed 2026-09-08: #1646,
  #1780, #1551, and #1572 all carry zero labels), so its silence is not
  completeness. Read that script's own header before trusting either its
  output or a bare `-` in this column as proof nothing is owed — no known
  reliable way exists in this repo today to derive that automatically.
- If the root cause has sibling call sites, the fix is an invariant test, not a
  site patch. Extend an existing registry test
  (`TestEveryDirectRoleGrantChecksAuthority`, `remote_reachability_registry_test.go`)
  rather than adding a one-off.
- Reasoning and the failures behind these:
  `keyorix-private/adversarial-review/LESSONS-LEARNED.md` and `SECURITY-INVARIANTS.md`.

## Closing/confirming an ADR-claimed security property (not an incident)

Same discipline as above, separate ledger: `docs/adr-conformance-enforced.tsv`
(`scripts/check-adr-conformance.sh`, a thin wrapper reusing
`check-closures.sh`'s exact verification logic). Use this one for an ongoing
architectural property an ADR asserts (e.g. "PBKDF2 uses 600k iterations",
"a machine identity can never hold a role at global scope") — properties that
were never an incident, just a design claim that needs to stay true. Add a row
whenever you land or touch a test that enforces one. Started 2026-09-07 from
the full-corpus ADR conformance pass
(`keyorix-private/adversarial-review/ADR-CONFORMANCE-MATRIX-2026-09-07.md`,
260 ENFORCED properties found, ~10 seeded here so far — see that file's own
tranche detail for the rest, and QUEUE.md for the incremental-population
follow-up). Don't transcribe a row from that matrix without re-running its
test first — a property verified during that pass is not the same claim as
"this test exists and passes right now."
