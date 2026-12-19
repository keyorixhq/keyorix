# Fuzz dictionaries for native Go fuzzing: `dict` and `dictgen`

Go's native fuzzer (`go test -fuzz`) has no dictionary support and no comparison
feedback (CMPLOG). A target that checks a 4-byte magic, then a version byte, gets past
that check only when the mutator happens to produce all five bytes. `fuzzkit/stdkit`
adds two pieces to close the gap without changing the engine:

- **`dict`** (`fuzzkit/stdkit/dict`) is a token decoder. In `ByteIndex` mode, each input
  byte below `Len()` is replaced by that dictionary token, and any other byte passes
  through raw. `VarintIndex` does the same with uvarint indexes, for dictionaries larger
  than 256. A truncated varint, or an index past the end, passes through raw, so every
  input decodes and nothing is rejected. The engine mutates indexes, and one mutated
  byte inserts a whole token.
- **`dictgen`** (`fuzzkit/stdkit/dictgen`, command `fuzzkit/stdkit/cmd/dictgen`) builds
  the dictionary from the code under test. It walks a package with `go/ast` and collects
  the literals that inputs are compared against:
  - `==`, `!=` and ordering comparisons;
  - `switch` cases;
  - map-literal keys and string-literal index expressions;
  - arguments of the `bytes`/`strings` matchers (`HasPrefix`, `Equal`, `Cut`, `Index` and
    the rest).

  Names are followed to package-level constants and variables, including
  `var magic = [4]byte{'K','X','K','S'}`. Integers become their decimal text, one byte,
  and big- and little-endian encodings at widths 2, 4 and 8. Output is sorted,
  deduplicated and capped (`-max-tokens`, default 256; `-max-len`, default 64), with one
  token per line. A token that needs it is Go-quoted, and `#` starts a comment. A
  `<out>.pos` sidecar lists every token's kind and `file:line:col`, so a reviewer can see
  why each token is there.

```sh
(cd fuzzkit/stdkit && GOWORK=off go build -o ../../.scratch/dictgen ./cmd/dictgen)
.scratch/dictgen -o internal/pqwrap/testdata/fuzz.dict ./internal/pqwrap
# dictgen: 20 tokens from 2 files -> internal/pqwrap/testdata/fuzz.dict (dropped by -max-tokens: 0, skipped by -max-len: 0)
```

On `internal/pqwrap` that run yields 20 tokens, including `KXKS`, `KXPW` and the version and
suite bytes. On `internal/auditverify/anchorbundle` it yields none: that parser is JSON
and compares no literals, so a dictionary is the wrong tool there.

## Wrapping a `[]byte` harness without changing its oracle

`dict.Wrap(d, body)` returns a function with the same signature as `body` that decodes
the input before calling it. The oracle code inside `body` stays exactly as it was:

```go
var keyfileDict = dict.MustLoad(dict.ByteIndex, os.DirFS("testdata"), "fuzz.dict")

func FuzzOpenKeyFileDict(f *testing.F) {
	f.Add([]byte{0x00, 0x01})                // seeds are index sequences now
	f.Fuzz(dict.Wrap(keyfileDict, openKeyFileBody))
}
```

Three rules:

1. **Add a sibling target; do not wrap the existing one in place.** Decoding gives
   every byte below `Len()` a new meaning, so the committed seed corpus of the original
   target would silently become different inputs. Move the original body into a named
   function (`openKeyFileBody`) that both targets call. The original target, its seeds and
   its `targets.d` row stay unchanged, and the sibling gets its own row.
2. **Seed the sibling with `d.Encode(...)`.** It turns token sequences into index bytes, and
   returns `ErrNotRepresentable` for a raw byte that would read as an index.
3. **For a `string` harness**, decode explicitly:
   `f.Fuzz(func(t *testing.T, s string) { body(t, string(d.Decode([]byte(s)))) })`.

Regenerate the dictionary when the parser's literals change, and commit `fuzz.dict` together
with `fuzz.dict.pos`.

## Effort to wrap the real harnesses (not done in this PR)

The keyorix root module does not import `fuzzkit/stdkit` (see the
[inventory](README.md#the-extraction-fuzzkitstdkit)). So a real wrap first needs `dict` in the
root module, in one of two ways:

- **Move `dict`'s canonical home to a new `dict` package under internal/fuzzutil** and add it to the mirror
  map, like every other stdkit package. That is about half an hour and is the recommended
  route.
- Option A (a real module import), which also has the Dockerfile cost.

After that, each `[]byte` harness takes about 15 minutes:

- extract the body;
- add the sibling target;
- generate and commit the dictionary;
- add the `targets.d` row;
- red-proof the sibling with one known-bad seed.

The two pqwrap targets below come to about 1.5 hours including the move.

## Pre-registered measurement plan

Nothing below has been run. Running it needs Andrei's 'да' and `GATE=ALLOW` on pve01 or the
measurement server. Results go to the session notes, not into repository docs.

**Question.** On real magic-value targets, does a dictgen dictionary through `dict`
reach the guarded code sooner than the raw harness, and how does it compare with
comparison feedback (gosentry CMPLOG)?

**Targets.** Both have a magic-guarded branch and an existing `targets.conf` row:

| Target | Guard | Note |
|---|---|---|
| `internal/pqwrap` `FuzzOpenKeyFile` (10m) | `DetectFormat` keyset branch: `len(b) > 60 && [4]byte(b[:4]) == "KXKS" && b[4] == KeysetVersion` (`internal/pqwrap/keyset.go:132`) | Its seeds already contain `KXKS`, so the measurement copy is seeded with the legacy-format and short seeds only. |
| `internal/pqwrap` `FuzzParseEnvelope` (10m) | `ParseEnvelope`: magic `KXPW` (`internal/pqwrap/pqwrap.go:361`), then suite and purpose switches (`pqwrap.go:123-135`) | Same seed treatment: no seed carrying `KXPW`. |
| optional third: `server/admin` repair-original sniff (`SQLite format 3\x00`, `PGDMP`) | `server/admin/audit_repair_row_original.go:87` | No harness exists. Include it only if one lands first. |

Two candidates were checked and rejected:

- `FuzzDecodePATScopes` and `FuzzParseExternalAnchorBundle` parse JSON. They have no magic,
  and dictgen finds no useful tokens for them.

**Arms.**

1. Raw: the target as is, with the magic-free seeds.
2. Dict: a sibling wrapped with `dict.Wrap`, dictionary from `dictgen ./internal/pqwrap`,
   seeds encoded with `d.Encode`.
3. CMPLOG: gosentry with comparison feedback, raw harness, on Linux, `FuzzOpenKeyFile` only.

**Metrics** (fixed before any run):

- **Time to first reach:** wall time from start to the first corpus entry that takes the
  guarded branch. This is judged offline by replaying each new corpus entry through
  `DetectFormat` / `ParseEnvelope` (for Dict, after decoding), using the entry's creation time.
  A run that never reaches it is censored at 20 minutes.
- **New interesting inputs at 20 minutes:** the number of entries the engine added to its
  corpus cache.

**Protocol.** Run 20 minutes per run, 3 repeats per arm and target, with `-parallel=1`
on one pinned core. Use the same Go toolchain and a fresh cache directory per run. Run the
arms interleaved (raw, dict, cmplog, raw, ...) so drift on the machine hits every arm
equally.

**Decision rule.** Wrap the real harnesses (the effort above) if Dict's median time to
first reach is at least 2× better than Raw on both targets, and its new-interesting count
is not more than 10% lower. If CMPLOG matches Dict on `FuzzOpenKeyFile`, record that the
rig's CMPLOG arm already covers the gap on Linux, and wrap only for the macOS and CI tiers.
Otherwise, record a null result and do not wrap.
