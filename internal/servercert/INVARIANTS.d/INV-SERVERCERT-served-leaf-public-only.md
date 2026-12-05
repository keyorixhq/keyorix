- **INV-SERVERCERT-served-leaf-public-only** `ServedLeaf` reads the certificate the
  listeners serve through the same `GetCertificate` hook `ListenerCertificate` handed to TLS
  (private-ca leaf, byo or legacy pair), so the compliance control and the crypto inventory
  describe what is actually served, not a file the configuration names. It returns the parsed
  public leaf (`*x509.Certificate`) only: the key of the `tls.Certificate` is never read, and no
  fingerprint is derived from it. A listener that failed to build registers nothing, and a source
  that returns no certificate is an error, never a guess. Why: ADR-126 2.12 (private-ca and
  acme have no file to re-read); the report must be read-only and secret-free.
  Guard: `served_test.go` `TestServedLeaf_EachSource`. **Not covered**: the auto_cert path,
  which issues on demand for a client's name and is reported as not observable.
