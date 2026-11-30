# Hostile-server fuzz harness: MongoDB Go driver v2

Attacks the real `go.mongodb.org/mongo-driver/v2` client (pinned in the repo
`go.mod`) by driving it, through its **public API only** (`mongo.Connect` + `Ping` +
`Database().RunCommand()`), against a loopback server whose MongoDB wire-protocol
replies — message framing, `opCode`, `messageLength`, OP_MSG sections and the BSON
documents inside them — all come from the fuzz input. No Keyorix wrapper is in the
path, so a finding here is a driver bug reportable upstream.

Keyorix uses this driver in `internal/dynamic/mongodb.go` to connect to an
operator-configured target MongoDB and run `createUser` / `dropUser`. The untrusted
input modelled here is the **target server's replies** — the hostile- or
compromised-target threat (same family as the G48 DNS-rebinding guards).

## Handshake coverage

The fuzzer controls the reply to the connection handshake via a `mode` byte:

- **mode 0** — the first reply (to the driver's `hello`) is fuzzer bytes, fuzzing the
  wire-header + OP_MSG + hello-reply BSON decode path directly.
- **mode 1** — the first reply is a canned VALID `hello` (built with the real
  `bson.Marshal`), so the driver proceeds to SCRAM `saslStart`; every later reply is
  fuzzer bytes, fuzzing the sasl / command reply BSON path.

Auth cannot complete (the fake cannot forge a SCRAM proof), so the deterministic
oracle (d) test uses a **credential-free** client to give Ping a real
success/failure distinction; this isolates the wire reader, which is auth-independent.

## Run

```
go test ./fuzz/thirdparty/mongodb/ -count=1            # seeds + oracle red/green

GOMAXPROCS=2 nice -n 10 go test ./fuzz/thirdparty/mongodb/ \
    -run=xxx -fuzz=FuzzMongoReply -parallel=2 -fuzztime=10m
```

## Oracles

See the package doc comment in `fuzz_mongo_test.go` for the five oracle classes and
**exactly what each does not verify**. Host safety: the fuzzer-declared
`messageLength` is clamped to `maxWireLen` (64 KiB) before the bytes reach the driver,
which bounds each wire read. Oracle (a) does **not** bound the number of connections:
after a hello reply with the OP_MSG `moreToCome` flag that yields no usable hello
(unparseable body or `ok:0`) the driver's heartbeat monitor reconnects with no backoff
(KFZ-2026-130, ~12k dials in 0.7 s on a fast host), so total allocation grows with host
speed. Oracle (e) bounds that churn: more than 25 failed server-monitor heartbeats in one
interaction fails the run. The one known `moreToCome` shape is exempt from (e), and from
the flat RESGUARD budget only when it actually floods; the canary
`TestMoreToComeHeartbeatFloodStillReproduces` fails when the driver stops flooding. Each connection also allocates about 2 to 2.5 bytes
per byte of reply it reads, so churn on a larger reply costs more per dial than churn on
a 5-byte one. Oracle (a) therefore budgets `allocCeiling` (32 MiB) plus `perDialAlloc`
per counted TCP dial plus `perByteAlloc` per byte the client read, and does not limit
the dial count itself. It does not verify a planted allocation smaller than the bytes
term's slack on an interaction that read a large reply. The uncapped pre-allocation
behaviour is probed once by `TestWireLengthBound`.

## Files

- `fuzz_mongo_test.go` — the fuzz target, hostile server, wire/BSON reply builders.
- `oracle_mongo_test.go` — deterministic red/green oracle validation + findings repros.
- `heartbeat_flood_test.go` — oracle (e) and the `moreToCome` exemption: canary, green control, red/green on plain values.
- `alloc_budget_test.go`, `large_reply_churn_test.go` — oracle (a) budget red/green and the KFZ-2026-130 churn replays.
- `resguard_mongo_test.go` — the RESGUARD budget probe and its red/green.
- `testdata/fuzz/FuzzMongoReply/` — minimised crash/interesting inputs (if any).
