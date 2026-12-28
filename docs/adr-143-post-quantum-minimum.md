# ADR-143: Post-quantum cryptography: scope and minimum (as built)

**Status:** Accepted. Decided by Andrei on 2026-12-25 (decisions D1 (a) to D5 (a) below). Written 2026-12-28 against origin/main `0358fd13c`.
**Date:** 2026-12-28
**Related:** [post-quantum-transport.md](post-quantum-transport.md), [design/post-quantum-transport.md](design/post-quantum-transport.md), [design/pq-key-wrapping.md](design/pq-key-wrapping.md) (Q1-Q10), [design-crypto-inventory.md](design-crypto-inventory.md), [security/signed-formats.md](security/signed-formats.md), ADR-116 (signed audit checkpoints, Proposed), ADR-120 (agent tokens), ADR-126 §2.10 (TLS bootstrap), ADR-064 and ADR-065 (update bundles, licences).

Not ADR-135 (session and impersonation lifecycle) and not ADR-128 (retired: reserved on 2026-12-04, content merged as ADR-127 Amendment 1). An older project note calls this decision "ADR-116"; that number is the signed audit checkpoints.

## Context

Until now the post-quantum decisions lived in design notes that call themselves drafts: the transport page ("not an accepted ADR") and the key-wrapping note ("draft for decision", Q1-Q9 decided 2026-10-23, Q10 open). A hygiene draft of 2026-12-21 and an independent review of 2026-12-25 (9 findings, none High) both found the record incomplete and partly stale. This ADR is the accepted record. It takes the minimum the review recommended, records what the code does on main, and lists every deferred item with the condition that reopens it.

External situation, as far as it bears on the decision: the EU coordinated roadmap asks for a start by end of 2026 and for high-risk uses to migrate by 2030 (guidance, not binding on Keyorix directly); the US agencies say there is no immediate widespread threat and that the first step is a cryptographic inventory. Go has offered X25519MLKEM768 by default since 1.24 and has `crypto/mlkem`, `crypto/mldsa` and `crypto/hpke` in the standard library at the toolchain in `go.mod`, so nothing below needs a new dependency.

"Post-quantum" here always means one of two things: confidentiality of data recorded today against a later quantum attacker (key exchange, key wrapping), or authenticity against a quantum attacker (signatures). The first is the urgent one; data already recorded cannot be protected later.

## Decision

### D1. Where the decision is recorded: this ADR (a)

This ADR is the record. The design notes stay as background and get dated corrections (see "Stale statements corrected"); where they disagree with this ADR, this ADR wins.

### D2. Scope accepted now: the minimum (a)

Accepted, as built:

1. **Transport.** Every Keyorix TLS listener and client uses Go's default key-exchange groups, which put X25519MLKEM768 first. No Keyorix code narrows them; the only `CurvePreferences` assignment allowed is `nil` (Go defaults), and the repo-wide guard enforces that. Pinned by `server/pq_transport_test.go`, `server/grpc/pq_transport_test.go`, `cli/internal/apiclient` (`TestInspectTLS_ReportsKeyExchangeGroup`, `TestHardenedClientWithCAFile_NegotiatesX25519MLKEM768`), `TestPQTransport_NothingNarrowsTheKeyExchange_RepoWide` and `TestPQTransport_GuardMatcher`. The AWS correction is D3.
2. **Symmetric core unchanged.** DEK and KEK AES-256-GCM, HKDF-derived HMAC keys, backup manifest HMAC, audit checkpoint HMAC (ADR-029), passphrase KDF, bcrypt and TOTP are outside the quantum question (Grover halves strength; 256-bit keys keep 128 bits).
3. **Public-key wrapping only where a public key protects a key**, and hybrid ML-KEM + X25519 when it is added (key-wrapping note Q1-Q9). As built today: classical age recovery-key recipients are accepted with a warning and hybrid `age1pq1…` recipients are accepted (Q5; `server/admin/recovery_key_encrypt.go`, `TestParseRecoveryKeyRecipient_HybridRoundTrip`, `TestWarnIfClassicalRecoveryKeyRecipient`).
4. **The inventory below** is complete for the public-key uses Keyorix chooses, with three classical public-key hops that protect stored keys or secrets (the notes said two).
5. **Azure Key Vault KEK wrap: posture warning** (key-wrapping note Q4, never built until now). `admin validate --posture` prints a warning, not a deviation, when encryption is on and `azure-kms` is the primary or a fallback key provider (`server/admin/posture_pq_kek.go`, `TestPQKEKWrapPosture`). The crypto inventory already marks the asset quantum-vulnerable.
6. **Every new signed format names its signature algorithm and allows more than one signature** (D5).

Deferred, each with its reopening condition: see "Deferred items".

### D3. AWS clients in FIPS mode: fix (a)

aws-sdk-go-v2 (v1.48.0) narrows its default transport's groups to P-256, P-384 and P-521 when Go's FIPS 140-3 mode is on (`GODEBUG=fips140=on` or `only`). Every Keyorix AWS client built on that transport negotiated P-384 in FIPS mode: the Secrets Manager connector, the aws-iam rotation executor, the AWS KMS key provider (which carries the wrapped KEK), aws-sts dynamic secrets, the S3 evidence sink, and the credential lookups `LoadDefaultConfig` makes for each.

Go's `crypto/tls` already limits its own defaults to FIPS-approved groups in that mode (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, P-256, P-384, P-521; plain X25519 is not offered). Clearing the SDK's list therefore keeps the client FIPS-conformant and restores the hybrid, so the FIPS rules do not require documenting a classical exception.

As built: `internal/awstransport` builds the one HTTP client all AWS clients use (`HTTPClient`, `Transport`, `LoadOption`) and clears the list there. Wire tests dial a Go-default TLS server and assert `CurveID == X25519MLKEM768` in default mode and again in a child process under `fips140=on` and `fips140=only` (`internal/testutil/fipsrerun`): `internal/awstransport` `TestHTTPClient_NegotiatesX25519MLKEM768_FIPS`, `internal/connect` `TestAWSConnectorTransport_NegotiatesX25519MLKEM768_FIPS`, `internal/crypto/awskms` `TestAWSKMS_New_NegotiatesX25519MLKEM768_FIPS` (drives the real `New`). The last two fail on the commit before the fix with "negotiated CurveP384".

Not covered: `migrate/internal/awssource` (separate module; its service client already uses Go's default transport, but its credential lookups use the SDK default). See "Deferred items".

### D4. The RSA secret export: list it and say so (a)

`keyorix secret export --format encrypted-json` (also selected by `--encrypt-for`) writes `keyorix-encrypted-export-v1`: a per-file AES-256-GCM key wrapped to the recipient's RSA public key with RSA-OAEP-SHA256 (2048 bits minimum). The documentation recommends it for air-gap transfer. A copied file can be stored now and opened once RSA falls, and a file already written cannot be repaired; the only remedy is to rotate the exported secrets and destroy the file.

As built: the crypto inventory and CBOM list it as `secret-export` (class `export-encryption`, RSA-OAEP-256, quantum-vulnerable; `TestBuild_SecretExportIsListedAsQuantumVulnerable`). The CLI prints one stderr line on every encrypted export saying the file is not quantum-resistant and still exits 0 (`TestSecretExport_EncryptedJSONSaysNotQuantumResistant`). No refusal, no new flag. The hybrid recipient is R14 (deferred).

### D5. Signature formats: algorithm field and room for a second signature (a)

No ML-DSA signing now. Every signed format Keyorix defines names the algorithm of each signature and can carry more than one signature, so Ed25519 + ML-DSA-65 can be added later without a format break.

As built (2026-12-26, before this ADR): update bundles and licence tokens use format 1 (`docs/security/signed-formats.md`, `pkg/trust/sigset.go`). Each signature names `alg` and `key_id`, up to four signatures per set; the algorithm that runs is the trusted key's, never the file's; an entry with an algorithm the binary does not implement refuses the whole set. Only Ed25519 is implemented.

Consequence for air-gapped sites, which the format already implies: a bundle that carries an ML-DSA signature is refused by every binary that does not implement ML-DSA. The release that adds the ML-DSA verifier must therefore ship signed with Ed25519 alone, and every air-gapped site must install it before bundles carry a second signature. That works only while Ed25519 is unbroken; it is the reason the slot exists before the first key is issued.

## Inventory of public-key cryptography

Every use of public-key cryptography in Keyorix, as of origin/main `0358fd13c`. "Chosen by Keyorix" means Keyorix picks the algorithm; "follows the peer" means an identity provider, authority or client picks it and Keyorix only verifies.

| Use | Algorithm | Code | Post-quantum state | Decision |
|---|---|---|---|---|
| TLS key exchange, listeners and all outbound clients (TLS 1.3) | X25519MLKEM768 first (Go default) | `server/tls_config.go`, `server/grpc`, `internal/connect`, `internal/awstransport`, `cli/internal/apiclient` | Hybrid PQ | D2.1, D3 |
| TLS 1.2 peers (outbound clients and listeners allow TLS 1.2 as minimum; strict listener mode is 1.3 only) | ECDHE | `MinVersion: tls.VersionTLS12` at each client site, e.g. `internal/dynamic/sql_transport.go`, `internal/k8ssync/rest_sink.go` | Classical: TLS 1.2 has no hybrid group, so a TLS 1.2-only peer gets a classical exchange | Deferred (TLS 1.2 floor) |
| Azure Key Vault KEK wrap | RSA-OAEP-256, key size set in Key Vault | `internal/crypto/azurekms`, inventory `kek` | Classical, harvest-now exposed; a wrapped KEK inside a backup stays exposed after the live key is rewrapped | D2.5 posture warning; deferred (Managed HSM symmetric key) |
| AWS and GCP KMS KEK wrap | assumed symmetric AES-256 | `internal/crypto/awskms`, `internal/crypto/gcpkms` | Symmetric if the customer key is symmetric; Keyorix does not check the key spec | Deferred (key spec check) |
| Recovery-key file to an age recipient | X25519 (classical) or ML-KEM-768 + X25519 (`age1pq1…`) | `server/admin/recovery_key_encrypt.go` | Hybrid accepted; classical warned | D2.3 (Q5) |
| Encrypted secret export | RSA-OAEP-SHA256 + AES-256-GCM | `cli/cmd/secret_export_encrypt.go` | Classical, harvest-now exposed | D4; R14 deferred |
| Update bundle and licence signatures | Ed25519, keys embedded at build time, format 1 signature sets | `pkg/trust`, `pkg/bundleverify`, `pkg/licenseverify` | Classical; format ready for a second algorithm | D5 |
| Release checksum signatures | Sigstore/cosign keyless (ECDSA) | `internal/releaseverify`, `cli/internal/sigverify` | Classical; follows Sigstore | Deferred (release signing) |
| Private CA and bootstrap server certificates | ECDSA P-256 | `internal/localca/rootkey.go`, `server/admin/init_secure.go:152` | Classical authentication; does not affect recorded-traffic confidentiality | Deferred (PQ certificates) |
| Agent tokens | Ed25519 | ADR-120 | Classical | Deferred (agent token signatures) |
| Signed audit checkpoints (planned) | Ed25519 + ML-DSA-65, both required | ADR-116 (Proposed, not built) | Planned hybrid | Deferred (ADR-116) |
| Per-record audit signatures | none yet | ADR-118, R8 | n/a | Deferred (R8) |
| OIDC ID tokens (verify only) | RS/PS/ES 256-512 | `internal/oidcverify/oidc.go` | Follows the identity provider | Out of scope while the provider is classical |
| SAML responses (verify only) | RSA/ECDSA XML signatures | crewjam/saml, goxmldsig | Follows the identity provider | Out of scope while the provider is classical |
| WebAuthn passkeys (verify only) | ES256, RS256, EdDSA; ML-DSA classified PQ if registered | `go-webauthn`, inventory `webauthn` | Follows the authenticator | Out of scope while authenticators are classical |
| RFC 3161 timestamps (verify only) | the authority's algorithm | `internal/notary/rfc3161.go` | Follows the authority | Out of scope |
| Database TLS client certificate and CA | whatever the operator configures | inventory `database-tls-certificate` | Operator's choice | Out of scope |

Not public-key and so outside the question: DEK and KEK AES-256-GCM, HKDF-derived HMAC keys (audit checkpoint, evidence, backup manifest), backup archives (stored ciphertext plus HMAC manifest, ADR-136), audit checkpoint HMAC (ADR-029), passphrase KDF, bcrypt, TOTP. Backups and audit anchors carry no signature a quantum attacker could forge.

## Stale statements corrected

Each correction is a dated note in the document named; the original text is kept.

| Document | Statement | Fact on main | Where corrected |
|---|---|---|---|
| post-quantum-transport.md, "What negotiates it" | Outbound connectors "offer it ... they use Go's default groups" | Not true for AWS clients in FIPS mode until D3; now true and tested for the AWS clients; other outbound clients rely on Go defaults with no wire test | dated note under the table |
| post-quantum-transport.md, revert switch | Keyorix sets no `CurvePreferences` anywhere | `internal/awstransport` sets it to `nil` (Go defaults) to undo the AWS SDK's FIPS list; the guard allows only `nil` | dated note |
| post-quantum-transport.md, FIPS section | Tested "on Go 1.27.2"; "`operator/` module declares Go 1.26.6" | Every module declares `go 1.27`; root and `operator/` pin `toolchain go1.27.5` | dated note |
| post-quantum-transport.md, "How this is kept true" | FIPS-mode test list covers listeners only | The AWS wire tests now run themselves in FIPS mode; no CI job runs the listener tests in FIPS mode | dated note |
| design/post-quantum-transport.md, FIPS risk row | "Tested: Go 1.27.2"; "`operator/` declares Go 1.26.6" | as above | dated note |
| design/pq-key-wrapping.md, status and §1 | "Keyorix has no FIPS mode today, and cannot run under `GODEBUG=fips140=only`" | Q7 was built: `internal/encryption/aead/aead.go` (random-nonce GCM), `internal/encryption/fips_selftest.go`, `internal/encryption/fips_mode.go`, a posture line | dated note |
| design/pq-key-wrapping.md, §1 and §3 | "Two classical public-key hops exist at rest today" | Three: Azure RSA-OAEP KEK wrap, classical age recipients, and the RSA-OAEP secret export | dated note |
| design/pq-key-wrapping.md, Q4 | "Posture warning now" for the Azure wrap | Not built until this ADR (D2.5) | dated note |
| design/pq-key-wrapping.md, §9 | "repo on 1.27.2" | `toolchain go1.27.5` | dated note |
| ADR-126 §2.10 | Classical certificates "must be re-checked before `private-ca` ships" | `private-ca` shipped without a recorded re-check; this ADR records it (PQ certificates deferred, trigger below) | here |

## Checks the 2026-12-21 draft left open

| Draft marker | Result (2026-12-28) |
|---|---|
| Workflows pin the Go version literally; no guard keeps them in step with `go.mod` | Confirmed. 38 `go-version: 1.27.5` literals in 12 workflows next to 13 `go-version-file` uses; no test or script compares them with `go.mod` (`deploy/dockerfile_go_toolchain_test.go` covers Dockerfiles only). A toolchain bump must edit all of them. Listed as a CI need; `.github/` is outside this change. |
| Go's OCSP code does not support ML-DSA issuers | Confirmed. `golang.org/x/crypto/ocsp` at the pinned v0.60.0 maps only RSA, DSA and ECDSA signature algorithms; an ML-DSA-signed response parses as an unknown algorithm. `crypto/x509` at Go 1.27.5 does parse ML-DSA public keys. Keyorix does not import the OCSP package. |
| ADR-116 and R11d not re-read for an existing slot decision | Read. ADR-116 decides hybrid Ed25519 + ML-DSA-65 (both required) for audit checkpoints only. Backlog item R11d plans an update-bundle manifest "signed hybrid Ed25519 + ML-DSA" after the ADR-116 patterns settle. Neither decides a slot for update and licence keys; format 1 (D5) supplies it. |
| Whether the `pqwrap` envelope can be reused for R14 | Yes, with one addition. `pqwrap.Wrap(pub, purpose, context, key)` wraps a symmetric key to a hybrid ML-KEM-768 + X25519 public key, and the suite registry cannot express a classical-only suite. R14 needs a new `Purpose` (today `PurposeDEK` and `PurposeBackupKey`) and a new export algorithm id; the `cli` module may import `internal/pqwrap` under Go's internal-package rule. The alternative is a hybrid age recipient (Q5 code path); R14 chooses between them. |

## Deferred items and what reopens each

| Item | Reopens when |
|---|---|
| R14: hybrid recipient for the encrypted export (pqwrap envelope or `age1pq1…`; RSA files stay readable) | the keyset work (R4) is scheduled; or a customer uses the export for archives kept longer than the 2027-12-31 review; or any general trigger below |
| Keyset with recipient slots as the at-rest format (Q1, Q10 open); wiring `pqwrap` into DEK rotation (R4, #3758 stays closed) | Q10 is decided; or a recipient other than the KEK is needed (escrow, offline recovery) |
| Azure Key Vault: symmetric Managed HSM key instead of RSA | a customer runs `azure-kms` in production |
| AWS/GCP KMS key spec check (refuse or warn on an asymmetric key) | a support case or review finds an asymmetric KMS key configured; or the next change to the KMS providers |
| ML-DSA signing for update bundles and licences (second signature in format 1) | the first production signing key is issued (#4889 pre-1.0 custody review); or any general trigger |
| ADR-116 signed audit checkpoints (hybrid) | ADR-116 is accepted; it must say that signed statements start at a recorded sequence number and the verifier accepts both kinds |
| Agent token signatures (ADR-120, Ed25519) | agent tokens get a lifetime above one year, or the general triggers |
| PQ (ML-DSA or composite) certificates for the private CA and bootstrap | the clients that matter (Go, the SDK runtimes, browsers for the UI) verify ML-DSA chains, and Go's OCSP and ACME code support ML-DSA issuers; CA rotation (ADR-126 §2.3) is the migration path |
| Release checksum signing | Sigstore offers a PQ signing option |
| TLS 1.2 floor on outbound clients and the default listener mode | a peer class Keyorix depends on is TLS 1.3 capable everywhere; strict mode already removes TLS 1.2 on listeners |
| AWS credential lookups in `migrate/` (separate module, cannot import `internal/awstransport`) | the next change to `migrate/internal/awssource`, or a FIPS-mode migration is requested |
| FIPS P-384 suite for key wrapping (Q8) | a FIPS-validated build becomes a product requirement |
| `cbomactual` coverage of `cli`, `operator`, `migrate` and `-strict` as a gate (review F5) | the next change to the inventory tooling |
| Three `internal/pqwrap` tests red under `fips140=only` (review F9; test helpers only) | a CI job runs the suite in FIPS mode |

General triggers, any one reopens every deferred item:

- A prospect, auditor or procurement document names post-quantum requirements.
- EU or Spanish authorities (CCN) publish binding requirements that apply to Keyorix.
- `GOFIPS140=certified` selects a Go Cryptographic Module with ML-KEM and ML-DSA validated, or a FIPS-validated build becomes a product requirement.
- The inventory finds another asymmetric item that protects data needing more than ten years of confidentiality.
- 2027-12-31 at the latest: review regardless.

## Consequences

- Claims stay limited to: hybrid post-quantum TLS key exchange by default, tested on the listeners, the CLI and the AWS clients, also in Go FIPS mode; AES-256 at rest; a CBOM-capable inventory that names every classical public-key hop; signed formats ready for a second algorithm. No post-quantum certificate claim, no post-quantum at-rest wrapping claim, no claim for other outbound clients beyond "Go defaults, not wire-tested".
- An operator sees the classical hops in three places: the crypto inventory (all), `admin validate --posture` (Azure KEK wrap), and the CLI (each encrypted export).
- `pqwrap` stays a codec until R4 or R14 is scheduled.
- Conformance rows: `ADR-143-D2-AZURE-KMS-POSTURE-WARNING`, `ADR-143-D3-AWS-KMS-HYBRID-IN-FIPS-MODE`, `ADR-143-D3-AWS-CONNECTOR-HYBRID-IN-FIPS-MODE`, `ADR-143-D4-SECRET-EXPORT-INVENTORIED`, `ADR-143-D4-EXPORT-SAYS-NOT-QUANTUM-RESISTANT` in `docs/adr-conformance-enforced.d/`.
