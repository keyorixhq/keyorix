# Round-trip, idempotence and equivalence oracle

ORACLE-ROUNDTRIP-1. Package: `internal/fuzzutil/roundtrip` (test-only helpers,
imported from `_test.go` files). Every check returns an `error` naming the
violated law, so a harness chooses its own reporting and the helpers are unit
tested against planted defects (`roundtrip_test.go`).

## What it checks

| Helper | Law |
| --- | --- |
| `Codec.CheckValue(x)` | `Parse(Serialise(x)) == x` for a value in the codec's domain |
| `Codec.CheckText(s)` | for text the parser accepts: `Parse(Serialise(Parse(s)))` equals `Parse(s)`, and `Serialise` of that is byte-identical to the first canonical form |
| `Idempotent`, `IdempotentString` | `f(f(x)) == f(x)` |
| `EquivalenceAgrees(a, b, rels...)` | every relation (uniqueness check, lookup, search, authorisation match, a key function wrapped by `KeyRelation`) gives the same same/different answer for the pair |
| `Variants(s)`, `Seeds` | NFC/NFD/NFKC/NFKD, upper/lower/title, Turkish dotted and dotless i, final sigma, zero-width and bidi controls, look-alike letters (whole word and one letter), trailing dot/space/NBSP, swapped separators; at most 96 variants per seed |

Text the parser rejects is never a violation. A harness states its domain
explicitly (for example "no separator byte inside a field") and checks the
value law only inside it; the domain filter lives next to the codec, in the test.

## Inventory

Mark: **W** = wired to the shared oracle by this change, **H** = an earlier
harness already exists (file named), **-** = no round-trip harness found.

### (a) Parse/serialise pairs

| Pair | Where | Mark |
| --- | --- | --- |
| Audit cursor encode/decode | `internal/core/audit_page.go` | W (`audit_cursor_roundtrip_oracle_test.go`); H `audit_cursor_fuzz_test.go` |
| Audit high-water mark `EncodeHighWater`/`ParseHighWater` (v1/v2/v3) | `internal/auditverify/checkpoint.go` | W (`highwater_roundtrip_oracle_test.go`); H `highwater_roundtrip_fuzz_test.go` |
| Anchor bundle JSON `MarshalAnchorBundle`/`ParseExternalAnchorBundle` | `internal/auditverify` | W (`internal/auditverify/anchorbundle/roundtrip_oracle_test.go`); no earlier harness |
| Secret export/import: dotenv, JSON, vault YAML | `cli/cmd/secret_export.go`, `secret_import_parsers.go` | H `secret_import_parsers_fuzz_test.go`; not wired under `cli/` in this change (separate module, owned by another session) |
| Encrypted-data envelope JSON | `internal/encryption/aead` | H `deserialize_fuzz_test.go` (parse side); round-trip law not wired |
| Server config save/load | `internal/config` | unit test `config_save_test.go`; no fuzz harness |
| Backup/restore archive | `server/admin` | live test `backup_restore_live_test.go`; no fuzz harness |
| License and bundle files, private-key PEM | `pkg/licenseverify`, `pkg/bundleverify` | unit round-trip tests; no fuzz harness |
| SAML/XML, TOML, YAML, URL validation | `internal/saml`, `fuzz/thirdparty/*`, SDKs | differential/hostile harnesses exist; no `Codec` wiring |
| Seal list, key-transition list, retention anchor | `internal/auditverify` (`ParseSeals`, `ParseKeyTransitions`, `ParseRetentionAnchor`) | - (parse-only; no encoder exported next to them) |

### (b) Normalisation points that decide equality

| Value | Normaliser | Uniqueness | Lookup | Display |
| --- | --- | --- | --- | --- |
| usernames, emails (account), role, group names | `identity.NewFoldedName` (PRECIS, NFC, case fold) | folded column | folded key | as typed |
| project names | `identity.FoldProjectName` (stored in `name_folded`) | partial unique index on `name_folded` | `GetProjectByName` | as typed |
| secret names, folder names | `identity.NewAddressName` (NFC, case kept) | exact | exact | NFC form |
| search terms (users, audit actor, secrets) | `identity.FoldForSearch` (Go side) and the SQL fold (store) | n/a | substring | as typed |
| setup-link and share-recipient email keys | `strings.ToLower` + trim in `internal/core` | n/a | prefix/equality | as typed |

Wired equivalence groups (`internal/storage/store/name_equivalence_oracle_test.go`,
`internal/identity/fold_idempotence_oracle_test.go`):

1. project name: uniqueness check, lookup by name and the identity fold agree on
   every (seed, variant) pair;
2. user search: `ListUsers{Search}` and the Go-side search fold agree on every
   (seed, variant) pair;
3. identity: `FoldProjectName` and `NewFoldedName` agree, and the four folds are
   idempotent over the corpus.

Candidate groups not wired: account email against the setup/share email keys;
tag matching; path-like names.

### (c) Number handling

| Surface | Edge values covered | Where |
| --- | --- | --- |
| anchor bundle JSON | `int64` min/max, `uint64` max, `2^53+1`, `1e3`, `1.0`, `-0`, `00` as written text | `internal/auditverify/anchorbundle/roundtrip_oracle_test.go` |
| high-water mark | `int64` max, negative count, `uint64` max head id | `highwater_roundtrip_oracle_test.go` |
| audit cursor | nanosecond extremes of `UnixNano`, 32-bit id bound, base64 spelling | `audit_cursor_roundtrip_oracle_test.go` |
| NaN, `-0.0` as floats | no first-party codec carries a float | - |

## Running

    go test ./internal/fuzzutil/roundtrip
    go test ./internal/auditverify -run CodecOracle
    go test ./internal/identity ./internal/storage/store -run 'Equivalence|Idempotent'

Fuzz targets use the `...CodecOracle` names and are run for short, bounded
campaigns only (60 s per target at most).

## Adding a target

Write a `Codec[T]` with parse/serialise/equal, call `CheckText` from a fuzz
target on arbitrary input and `CheckValue` on values inside the stated domain.
For an equality group, build one `Relation` per function and call
`EquivalenceAgrees` for every (seed, variant) pair from `Seeds`/`Variants`.
