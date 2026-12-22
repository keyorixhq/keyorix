# Kill-rate of the fuzz targets

A surviving mutant is a place in the code that a harness runs, or never reaches, without any oracle failing.
`crbx-fz health` changes a target's function one small step at a time and fuzzes the harness against each
changed copy; the share of copies the harness fails on is its kill-rate. This page describes where those numbers
are stored and how they are read. The scores they feed are an ordering of where to work next, not a measure of
how safe the code is.

## The sidecar: `scripts/fuzzing/kill-rate.tsv`

One row per target, tab separated, optional `#` comment lines, one header line. It is a separate file because
`targets.d/*.conf` and `targets.d/BUDGET.tsv` are read by the fuzz rig, `validate-budget.sh`, the PR gate and
other parsers; an extra column there would reach all of them. Nothing in this repository reads the sidecar:
`crbx-fz targets --kill-rate` and `crbx-fz survivors rank` do, outside the repository.

| column | meaning |
|---|---|
| `target` | the `targets.d` file name without `.conf` (`<pkg-slug>__<FuzzFunc>`) |
| `mutants` | changed copies that compiled and ran |
| `killed` | copies the harness failed on |
| `survived_not_reached` | survivors the seeds never run |
| `survived_not_observed` | survivors the seeds run and no oracle saw |
| `survived_equivalent` | survivors that `health` proves equivalent (the change cannot alter behaviour) |
| `inconclusive` | the fuzz worker died and the input could not be reproduced |
| `measured_at` | `YYYY-MM-DD` |
| `crbx_fz_sha` | the commit of `crbx-fz` that ran `health`, 7 to 40 hex digits |
| `operators` | the mutation operators used, comma separated |

`mutants` minus the other count columns is the number of survivors whose reach could not be measured.

Rules for a row:

- It comes from the stored JSON of one `health` run, copied as it is. A number that was not measured is not
  written; a target with no run has no row.
- One row per target. A re-measurement replaces the row, and the new `measured_at` and `crbx_fz_sha` say when
  and with what.
- The `target` must name an existing `targets.d` file; a row for a removed or renamed target is dropped by the
  reader with a warning, and should be deleted here.
- The row carries counts only: no source text of a change, no input bytes.

## What it does not tell

- A kill-rate depends on the operators and on how many changed copies the run was allowed (`operators` column).
- A survivor can be an equivalent mutant that no proof of `health` caught.
- "Not reached" is the line coverage of the seeds; the fuzzer may still run the line.

## Current state

The file has the header and no rows: no `health` output for a `targets.d` target is committed yet. Rows are
added when a run is stored.
