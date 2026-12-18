# Run telemetry from bash (schema 1)

`scripts/fuzzing/lib/telemetry.sh` writes the same four files as the Go engine
(`engine/telemetry` in corobix-private, schema 1): `manifest.json`, `host.jsonl`,
`events.jsonl`, `results.jsonl`. A run that mixes shell and Go steps can share one
directory, and `crbx-fz record report DIR` reads either writer's output.

It works with bash 3.2 (macOS) and bash 5, needs no `jq`, and is **opt-in**.

## Switching it on

Nothing is written, printed or created unless `RUN_TELEMETRY_DIR` is set. With it
unset every `tm_*` function returns 0 at once.

```bash
RUN_TELEMETRY_DIR=/abs/path/to/run1 scripts/fuzzing/oracle-health/oracle-health.sh
crbx-fz record report /abs/path/to/run1
```

One directory is one run. A second `tm_start` in the same directory rewrites
`manifest.json` (its start time) and appends to the other files.

## Using it from a script

```bash
. "$here/../lib/telemetry.sh"
tm_start "" "$0" "$@"                  # DIR defaults to $RUN_TELEMETRY_DIR
tm_event start plant-defect "$id"      # tm_event KIND PHASE ID [KEY=VAL...]
tm_event end   plant-defect "$id"
tm_result "$id" "$word" kind=plant-defect wall_s=12
tm_end "$code"
```

Every call is written `|| :` in the wired scripts: telemetry never stops the run it
records. A write failure prints one line on stderr and returns 1; refused input
returns 2. Refused text is not repeated in the message.

`tm_event` takes KIND (`start`, `end` or `note`), PHASE and ID, then up to 8
`KEY=VAL` fields. The Go engine reads phase and id out of a `CRBX-EVENT` line, so the
bash form carries them as positional arguments rather than as KEY=VAL.

## What is checked before a line is written

The limits are those of the Go writer: names up to 64 characters of
`[A-Za-z0-9_.:-]`; ids up to 200 characters; field values up to 64 characters of
`[A-Za-z0-9_.:/@#,+%-]`, otherwise refused. A field whose name looks like a secret
(`token`, `secret`, `passw`, `credential`, `api_key`, `private_key`, `auth`,
`cookie`, any case) is written as `<dropped>`. The command line in the manifest is
cut down further than in Go: the base name of the program, `--`, flag names, and
`--flag=<dropped>`; everything else is `<dropped>`.

## Outcome words

`tm_result` accepts the unified words (`engine/outcome`) and maps the oracle-health
words. Anything else is refused, never mapped silently.

| oracle-health word | written as |
|---|---|
| DETECTED, BLIND-FIXED | killed-by-seeds |
| MISSED | survived |
| KNOWN-BLIND | known-blind |
| WRONG-MARKER | wrong-marker |
| CONTROL-RED | control-failed |
| PLANT-STALE, PLANT-BROKEN | harness-error |
| SKIP | skip |

The checker words `ok`, `failed`, `killed`, `not-built`, `inconclusive`,
`control-ok` and `control-FAIL:<x>` are kept as written, as the Go writer does.
`CONF-ERROR` is not an outcome word, so oracle-health writes a `note` event for it.

## What is not written

Interval host sampling (the bash side writes one sample at start and one at end),
`disk_busy`, `cpu_temp_c`, `price_per_hour_eur` and `events_rejected`. Host samples
need `/proc`; on macOS `manifest.json` says `"host": false` and `host.jsonl` is not
created.

## How it is tested

`scripts/fuzzing/lib/tests/telemetry.bats` plays the shared vector
(`testdata/vector.tsv`) through the library and compares `events.jsonl` and
`results.jsonl` byte for byte with the Go writer's golden files. The sha256 of the
three copied files and the corobix-private commit they come from are in the header
of that test. It runs every case under `/bin/bash` and the first `bash` on `PATH`.
The oracle-health tests check that a run with telemetry unset is unchanged.
