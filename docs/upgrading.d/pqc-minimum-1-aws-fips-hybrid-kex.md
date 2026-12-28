## AWS connections in FIPS mode now offer the hybrid post-quantum key exchange

**What changes.** Only when Keyorix runs with Go's FIPS 140-3 mode on (`GODEBUG=fips140=on` or
`fips140=only`): connections to AWS (Secrets Manager, IAM, KMS, STS, S3 and the credential
endpoints) now offer X25519MLKEM768 first, as every other outbound connection already did, instead of
only P-256, P-384 and P-521. All of these groups are FIPS-approved; plain X25519 is still not offered.
Without FIPS mode nothing changes.

**Who should check.** Deployments in FIPS mode that send AWS traffic through a TLS-inspecting proxy or
firewall which rejects ML-KEM key shares. Such a device would already break every other outbound
connection; if it does, the connection fails at the handshake. See docs/post-quantum-transport.md.
