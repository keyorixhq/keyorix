# deploy/trust: the release trust anchors (public keys only)

`make` reads the Ed25519 **public** keys that every `keyorix` and `keyorix-server` build embeds
(ADR-062) from two files here:

| File | Make variable | Verifies |
|---|---|---|
| `update.pub` | `TRUST_UPDATE_KEYS` | update bundles (`keyorix bundle verify` / `import`, ADR-064) |
| `license.pub` | `TRUST_LICENSE_KEYS` | license tokens (`keyorix license install` / `status`, ADR-065) |

Format: one key per line, `<key-id>=<base64 public key>@YYYY-MM-DD`, the last day (UTC) the key
is trusted at the end (`<key-id>=<base64 public key>@2028-06-30`). `keyorix trust keygen
--valid-until <date>` prints this line under "Line to commit", with the key's fingerprint;
`keyorix trust list deploy/trust` shows what the committed lines say. The release gate refuses a
line without the date (decision D1, 2026-12-18): such a key would be trusted by every binary
built from it for ever. The date is zero-padded, a real calendar day, and not in the past when
`make release` runs; `scripts/release/trust-keys.sh` refuses anything else, and
`binary-readback.sh keys` reads the suffix back from the built binary and refuses a malformed one. `#` starts a comment; start each file with one saying the content is a public key:

```
# Keyorix release trust anchor (update bundles): PUBLIC key only, safe to publish.
# The private half never enters this repository or CI (docs/operations/trust-key-custody.md).
update-2026=<base64>@2028-06-30
```

**Nothing secret belongs here.** The `*.private.pem` file `keygen` writes next to the public one
stays offline with its custodian (a `.gitignore` here keeps `*.pem` and `*.private.*` out of git).

Behaviour:

- A missing or empty file gives a build that trusts no key: every bundle and license is refused
  (`no trusted keys configured for purpose`). That is the state of a dev build.
- `make release` runs `make trust-keys-check` first and stops, naming the file, unless both files
  hold well-formed, dated keys with separate public keys and key-ids that do not look alike
  (ASCII case, `o`/`0`, `i`/`l`/`1`) (`scripts/release/trust-keys.sh`). There is no placeholder
  that passes. A key-id is an ASCII letter or digit, then up to 63 of `[A-Za-z0-9._-]`; the
  base64 is the canonical encoding (one spelling per key). `pkg/trust` refuses the same at start.
- `server/Dockerfile` (the published `ghcr.io/keyorixhq/keyorix-server` image) reads the same two
  files and runs the same check for a `v<digit>...` `VERSION` build argument, so a tag image
  cannot be built without the keys either. Other versions are dev builds. `.dockerignore`
  re-includes these two files and the script; `deploy/dockerfile_trust_keys_test.go` keeps it so.
- A line with a character outside `[A-Za-z0-9._+/=@-]` (shell syntax, a comma, a typographic
  quote, a byte-order mark, a blank inside the line) is never passed on to the build: a dev build
  drops it with a warning naming the line; the release gate, the tag image build and
  `binary-readback.sh keys` refuse the file, naming the line.
- `TRUST_UPDATE_KEYS=...` / `TRUST_LICENSE_KEYS=...` on the make command line or in the
  environment replace the file (tests, one-off builds); the check applies to them the same way,
  except that their keys may omit the date.
- Several lines = several trusted keys (rotation overlap). Removing a line revokes the key for
  binaries built afterwards only.

Custody, the release step and rotation: [`docs/operations/trust-key-custody.md`](../../docs/operations/trust-key-custody.md).
Tests: `scripts/release/trustembed`.
