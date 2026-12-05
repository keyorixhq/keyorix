- **INV-SERVERCERT-served-leaf-public-only** `ServedLeafOf` reads the certificate one
  listener serves through the same `GetCertificate` hook `ListenerCertificate` handed to TLS
  (private-ca leaf, byo or legacy pair), so the compliance control and the crypto inventory
  describe what is actually served, not a file the configuration names. Each listener is read
  on its own (`EnabledTLSListeners`): under the legacy source HTTP and gRPC serve different
  files, and one listener's certificate never stands in for the other's. It returns the parsed
  public leaf (`*x509.Certificate`) only: the key of the `tls.Certificate` is never read, and no
  fingerprint is derived from it. A listener that failed to build registers nothing (and forgets
  an earlier hook), and a source that returns no certificate is an error, never a guess. Why:
  ADR-126 2.12 (private-ca and acme have no file to re-read); the report must be read-only and
  secret-free.
  Guard: `served_test.go` `TestServedLeaf_EachSource`, `TestEnabledTLSListeners`. **Not covered**:
  the auto_cert path, which issues on demand for a client's name; such a listener registers
  nothing and is reported as not observable (Unknown), never as another listener's certificate.
