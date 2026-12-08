- **INV-SERVERCERT-acme-leaf-read-only** Under source acme `ServedLeafOf` reads the leaf through
  the reader registered with `UseACMELeaf` (`acmecert.Source.CachedLeaf`), never through the
  listener's `GetCertificate`, which needs a client's server name and may order a certificate.
  The reader reads `acme_cache` only: no request to the CA, no lease, no row written, no
  autocert call; it returns the public leaf only and clears the decrypted entry that holds the
  key. It reports a certificate only where autocert would serve one (valid now, covering its
  domain); a missing, expired, not-yet-valid or wrong-name entry is a
  `*servercert.UnobservableError` (control Unknown, CBOM `unknown`, with the reason and no log
  line), never a valid certificate. A database or decrypt failure stays an error and is logged
  by the readers. A listener rebuilt or failed keeps no reader (`RegisterServed` forgets it),
  and clearing the source (`UseACME(nil)`) clears its reader.
  Why: ADR-126 2.12; #5245 (the control and the CBOM were Unknown for every acme server and
  logged a failure on every read).
  Guard: `internal/acmecert/leaf_test.go` `TestCachedLeaf_ReadsTheCacheOnly`,
  `TestCachedLeaf_FailureIsNotAState`; `served_acme_leaf_test.go`
  `TestServedLeaf_ACMEReadsTheLeafReader`; `server/wire_transport_certificate_acme_real_test.go`
  `TestTransportCertificate_ACMERealSource`. **Not covered**: the RSA (`<domain>+rsa`) entry
  autocert serves to a client without ECDSA support is not read; the cached key is not
  compared with the certificate (a mixed entry does not decrypt: entries are sealed with their
  name as associated data).
