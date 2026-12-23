### Security
- **The release key gate fails on a key line it would drop.** A line of `deploy/trust/update.pub` or `license.pub` with a stray `;`, a typographic quote, a byte-order mark or a blank inside the key used to be dropped with a warning while `make trust-keys-check` passed on the other keys. Now `make trust-keys-check`, the `v*` image build (`spec --release`) and `binary-readback.sh keys` refuse the file and name the line. Dev builds still drop the line with a warning.
- **`pkg/trust` parses keys as strictly as the release gate.** Only the canonical standard base64 of a 32-byte key is accepted, with no blanks inside an entry. The registry refuses a key-id outside `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, a key-id it already trusts (it used to replace the key silently), a key-id that differs from a trusted one only in ASCII case, `o`/`0` or `i`/`l`/`1`, and one public key under two key-ids of a purpose. The release gate refuses the same.
- **The release key gate gives one verdict under every shell.** Under ksh93 an `exit` inside a pipeline ended `trust-keys.sh check` with exit 0 after the update keys, before the license keys were checked. The script now avoids that and pins `LC_ALL=C`.

### Changed
- **A release key line needs a validity end (breaking before 1.0).** `make trust-keys-check` and the `v*` image build refuse a key file line without `@YYYY-MM-DD` and name the line. Keys given in `TRUST_UPDATE_KEYS` / `TRUST_LICENSE_KEYS`, dev and nightly builds, and binaries are unchanged.

### Testing
- `pkg/trust/testdata/keyfile-cases.tsv` is one case table for the release gate (`scripts/release/trustembed`, through `make trust-keys-check` and under each of sh, dash, bash and ksh that is installed) and for the binary's parser (`pkg/trust` `TestKeyFileCases`).
