# Signed formats: update bundle and licence token

Keyorix verifies two signed payloads offline: the update bundle (`keyorix bundle verify`,
`keyorix bundle import`, [ADR-064](../adr-064-air-gap-update-bundles.md)) and the licence token
(`keyorix license install`, `keyorix license status`, the server's licence gate,
[ADR-065](../adr-065-offline-license-validation.md)). This page describes format 1 of both,
the only format this version reads and writes. Code: `pkg/bundleverify`, `pkg/licenseverify`,
`pkg/trust` (`sigset.go`).

## Rules shared by both

- **Strict decoding.** The signed JSON is decoded with `encoding/json/v2` and
  `RejectUnknownMembers`: an unknown field, a repeated field, a field name in other case
  (`"Version"`) and data after the document are refused. A missing or unknown `format` is
  refused and named as such, so a newer payload says it is newer.
- **The signature covers the exact payload bytes**, and the payload is parsed only after a
  signature over those bytes verified.
- **The key-id lives in the signature, not in the payload.** The signed payload names no key.

## Signature set

The signature part of both formats is one JSON document:

```json
{"format":1,"signatures":[{"alg":"ed25519","key_id":"update-2027","sig":"<standard base64, padded>"}]}
```

| Field | Rule |
|---|---|
| `format` | `1`. Anything else is refused. |
| `signatures` | 1 to 4 entries. Each needs a non-empty `alg`, `key_id` and `sig`; a key-id may appear once. |
| `alg` | The signature algorithm. This version implements `ed25519` only. |
| `sig` | The signature bytes in standard, padded base64. Other encodings are refused. |

What a verifier does with the entries (`trust.KeyRegistry.VerifySet`):

| An entry … | Effect |
|---|---|
| names an algorithm this binary does not implement | the whole set is refused, even beside a valid signature; it is never skipped |
| names a trusted key of another algorithm | refused (`algorithm does not match the trusted key`); the algorithm that runs is always the trusted key's, never the value in the file |
| is by a trusted key and does not verify | the whole set is refused; a valid signature does not outvote it |
| names a key-id this binary does not trust, or a trusted key past its validity end | counts for nothing |
| is by a trusted key and verifies | accepted; at least one entry must be accepted, and the first one is reported |

So of two signatures, a valid one by a trusted key plus one by a key this binary does not know
verifies (a key rotation overlap). A valid one plus one with an unknown algorithm is refused: a
binary that cannot check every algorithm named cannot vouch for the payload.

## Update bundle

A gzip-compressed tar. The first entry is `manifest.json`, the second `manifest.sig` (a
signature set over the exact `manifest.json` bytes), then the component files.

```json
{"format":1,"product":"keyorix","server_variant":"standard","version":"v1.4.0",
 "released_at":"2026-12-01T00:00:00Z","min_upgrade_from":"v1.3.0",
 "components":[{"path":"images/server.tar","sha256":"…","size":123}]}
```

| Field | Rule |
|---|---|
| `format` | `1` |
| `product` | `keyorix` |
| `server_variant` | `standard` or `airgap`: the server build the bundle carries |
| `version`, `released_at`, `min_upgrade_from`, `components` | unchanged from ADR-064 |

`keyorix bundle import` requires `--server-variant standard|airgap` and refuses a bundle for the
other variant before staging anything. `bundle verify` prints the variant and does not compare
it.

## Licence token

`base64url(payload) "." base64url(signature set)`, both unpadded base64url.

```json
{"format":1,"licensee":"Example Ltd","plan":"…","features":["airgap_updates"],
 "issued_at":"2026-12-01T00:00:00Z","not_after":"2027-12-01T00:00:00Z","deployment_id":"…"}
```

`format`, `licensee`, `issued_at` and `not_after` are required; `plan`, `features`,
`deployment_id` and `max_seats` keep their ADR-065 meaning. A token that fails any rule on this
page is `invalid` and the server runs the community baseline, as for a bad signature.

## Not covered

- Algorithms other than Ed25519. The `alg` field and the "unknown algorithm refuses" rule exist
  so a later binary can add one without a format change. This version adds none.
- Release checksum signatures (`keyorix verify-release`) use their own format and are not
  described here.
