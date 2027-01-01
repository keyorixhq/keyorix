# Caveat: v0.97.0 and earlier embed no update or license key

> **v0.97.0 and earlier embed no key** (checked 2026-12-18). The build wiring is done ([#4889](https://github.com/keyorixhq/keyorix/issues/4889), closed); the first release that embeds a key is the first one this caveat stops applying to.

This is the one place the caveat is worded. Documents that describe update-bundle
verification (ADR-064) or offline license validation (ADR-065) as working link here
instead of repeating it. What it means in practice:

- `keyorix bundle verify` on a published binary fails closed with
  `no trusted keys configured for purpose`; `keyorix license install` refuses every token.
- The mechanisms themselves are implemented and were proven offline with a build that
  embeds a test key: [`docs/operations/airgap-proof.md`](../operations/airgap-proof.md).
- Only a build that embeds keys verifies. The airgap proof used a test key for this. Custody
  was decided on 2026-12-01 and the build now embeds the keys committed in `deploy/trust/`;
  `make release` (the CLI and server tarballs) and the `v*` tag build of `server/Dockerfile`
  (the `ghcr.io/keyorixhq/keyorix-server` image) both refuse to build without them
  ([trust-key-custody.md](../operations/trust-key-custody.md)). The caveat holds until a
  release is tagged with the production public keys committed, for the tarballs and the image.

## Removing it (the release that embeds keys)

1. Delete this file.
2. Delete every pointer to it: `rg -n "EMBEDDED-KEY-CAVEAT" docs` lists each one (each is a
   single line carrying that marker in an HTML comment).
3. Update `docs/operations/incident-response.md` section 6, which states the same fact in its
   own words.
