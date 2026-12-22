# Cross-architecture differential (ARCHDIFF-1)

The committed seed corpus is replayed on two CPU architectures (arm64 and amd64). For every
(target, seed) a 256-bit digest of the observable result is written; two digest directories
are then compared. A difference points at an endianness, `unsafe`, alignment, float,
platform-size or map-order assumption. No seed bytes and no result bytes are ever written:
a record names the target, the seed's sha256 and the result digest only.

## What is digested

`internal/fuzzutil/archdiff` holds a small `Observer`. It is the same idea as the `Observe`
helper of the determinism oracle (DETERM-1, not merged when this was written), kept as a
separate tiny helper so the two do not depend on each other; they can be unified once
DETERM-1 lands.

The digest is a 256-bit non-cryptographic hash (two FNV-128 hashes, compared for equality only) over a canonical stream: every value carries a type tag and a
length prefix, so it never depends on host byte order, word size or map iteration order.

- integers of any width are recorded as 64 bits (`int32(-5)` and `int64(-5)` agree);
- structs: exported fields in declaration order; slices in order; maps sorted by the digest
  of the encoded key; pointers by target; `time.Time` as UTC nanoseconds plus zone offset;
- errors by their text (`Err`) or by sentinel class (`ErrClass`); a panic records its
  dynamic type only (the message may quote the input);
- floats by bit pattern (`FloatBits`) or with NaN folded to one value (`Float`).

A probe (`internal/fuzzutil/archdiff/probes`) reduces one stateless target to what a caller
can observe: return values, errors, rendered output. 43 targets: 19 of this repository's
parsers, formatters and crypto helpers (`auditverify`, `keyfiles`, `identity`, `logging`,
`netutil`, `ports`, `recoverykey`, `secrettemplate`) and 24 over the libraries those parse
with (YAML, TOML, JSON, CBOR, XML, PKCS#7, JWT, OTP, UUID, text/unicode, big numbers, hashes,
KDFs, AEAD, signatures, encodings, time, strconv, float arithmetic). `archdiff list` prints
them. PostgreSQL, network and clock-driven targets are out of scope.

Seeds are the committed `testdata/fuzz/<Fuzz...>` entries of the matching harness plus 36
built-in edge seeds (empty, NUL, long, invalid UTF-8, huge/NaN/denormal floats, ...) that every
target replays, because several committed corpora are thin.

## What is masked

| masked | why |
|---|---|
| NaN sign and payload (`Float`) | the CPU picks them (x86 negative quiet NaN, arm64 positive); the Go spec leaves them unspecified. `FloatBits` keeps them for probes that want to see them |
| `unable to` vs `cannot` in error text | `encoding/json/v2` picks the wording at random per call; found as a same-machine flake by the self-consistency gate |
| temporary directory path in an error | the keyfiles probe replaces the per-run directory with `<dir>` |
| hostnames (`netutil.redact-url`) | never resolved, the probe records `hostname-unresolved`: a DNS answer depends on the host's resolver and network, not on the architecture |
| time, pid, random output, operating-system error text | never recorded; a probe uses `ErrClass` or leaves it out |

A new mask needs a reason that is true on one machine too: the self-consistency gate below
is how a gap is found.

## Digest files

`<out>/<target>/<seed-sha256>.digest`, one TSV line: `target`, `seed sha256`, `result digest`,
`Go version`, `GOARCH`, `commit`, `GOOS`. Written atomically. `ReadDir` rejects a malformed
file or one whose path does not match its content.

## Comparison protocol

1. Pick one commit and one Go toolchain; both sides use them. Compare warns when the commit,
   Go version, or both GOOS/GOARCH differ or coincide (`-strict` makes a warning fail).
2. Self-consistency gate: run one side twice on the same machine and compare. It must be 100%
   equal, otherwise there is nondeterminism to mask first, and an architecture result is not
   trustworthy. (This found the json/v2 wording above.)
3. Run the other architecture and compare.
4. `scripts/fuzzing/archdiff-compare.sh [-strict] DIR_A DIR_B` prints per target: seeds
   compared, equal, different, missing on one side (present only in B is `missing-A`, only in
   A is `missing-B`), then `DIFF <target> <seed-sha256>` lines. Exit 0 all equal, 1 any
   difference or missing seed, 2 usage or read error.
5. To look at a differing seed, find the file by sha256 in the target's corpus directory or
   in the built-ins (`internal/fuzzutil/archdiff/seed.go`). Do not paste its bytes into an
   issue or PR; a crash-reproducing input goes only to the private registry.

## Running it

arm64 side (this repository's replay lane, `--digest` mode; no oracle runs):

    scripts/fuzz/oracle-retrofit.sh --digest .scratch/archdiff-arm64
    scripts/fuzz/oracle-retrofit.sh --digest .scratch/archdiff-arm64 --only crypto-   # subset

amd64 side, on a linux/amd64 host (pve01 or a Scaleway server). It needs `git` and Go; the
script refuses to run when GOARCH is not amd64 or the tree is dirty:

    git clone https://github.com/keyorixhq/keyorix && cd keyorix
    git checkout <commit printed by the arm64 run>
    scripts/fuzzing/archdiff-amd64.sh                # writes ./archdiff-amd64 and ./archdiff-amd64.tgz

Copy `archdiff-amd64.tgz` back, unpack it, and compare:

    tar -xzf archdiff-amd64.tgz
    scripts/fuzzing/archdiff-compare.sh -strict .scratch/archdiff-arm64 archdiff-amd64

Without a second machine: on an Apple-silicon Mac with Rosetta (`arch -x86_64 true` works),
build the same tool with `GOARCH=amd64` and run it under `arch -x86_64`. The two runs share
GOOS (darwin), so only the architecture differs:

    go build -o .scratch/archdiff ./internal/fuzzutil/archdiff/cmd/archdiff
    GOARCH=amd64 go build -o .scratch/archdiff-amd64 ./internal/fuzzutil/archdiff/cmd/archdiff
    .scratch/archdiff digest -root . -out .scratch/d-arm64 -commit "$(git rev-parse HEAD)"
    arch -x86_64 .scratch/archdiff-amd64 digest -root . -out .scratch/d-amd64 -commit "$(git rev-parse HEAD)"
    .scratch/archdiff compare .scratch/d-arm64 .scratch/d-amd64

## Result of the first run

arm64 (Apple silicon, darwin) against amd64 under Rosetta, same source and same toolchain
(go1.27.5), 43 targets, 1659 seeds: 1619 equal, 40 different, 0 missing. Self-consistency
(repeated arm64 runs): identical.

All 40 differences are in three float probes that exercise the Go compiler and standard
library only, not repository code:

| target | different | cause |
|---|---|---|
| `math.float-fusable` | 12 of 36 | arm64 fuses `x*y+z` into an FMA, amd64 does not; the Go spec allows both |
| `math.float-to-int-conv` | 17 of 36 | out-of-range float to integer conversion is implementation-defined |
| `math.float-transcendental` | 11 of 36 | `Pow/Exp/Log/Sin/Cos/Atan2/Hypot` are not correctly rounded and have per-architecture implementations |

`math.float-exact` (`math.FMA`, `Sqrt`, `Floor`, `Round`, a float32 round, which IEEE-754
requires to be exact) is equal on all 36 seeds. These three are kept as expected
platform-dependent controls: they prove the lane can see float differences. If repository
code ever feeds one of these operations into persisted or signed output, the divergence
becomes a product risk, and the compare lists it by target and seed.

## Limits

- Rosetta executes amd64 instructions on arm64 hardware; it can differ from a native amd64
  CPU in instruction-level corners (x87, some SIMD). Run the native amd64 side before
  concluding about a float difference.
- Probes call exported APIs over committed corpora; there is no result-exposing harness, so a
  function nobody exports is not observed. Thin corpora are supplemented by 36 built-ins.
- Two machines of the same endianness and word size cannot show endianness or `uintptr`
  assumptions. Both arm64 and amd64 are little-endian 64-bit; the unit test
  `TestRedProofPlantedArchDependence` shows the compare catches such differences when they
  exist, using emulated pointer size and byte order. A big-endian or 32-bit run
  (`GOARCH=s390x` under QEMU, `GOARCH=386`) uses the same commands.
