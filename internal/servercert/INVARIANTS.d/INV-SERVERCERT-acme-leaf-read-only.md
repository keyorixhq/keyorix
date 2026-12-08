- **INV-SERVERCERT-acme-leaf-read-only** Under source acme `ServedLeafOf` reads the leaf through
  the reader registered with `UseACMELeaf` (`acmecert.Source.CachedLeaf`), and `ServedLeavesOf`
  reads one certificate per configured name through `UseACMELeaves`
  (`acmecert.Source.CachedLeaves`), never through the listener's `GetCertificate`, which needs a
  client's server name and may order a certificate. The readers read `acme_cache` only: no
  request to the CA, no lease, no row written, no autocert call; they return public leaves only
  and clear the decrypted entry that holds the key. They report a certificate only where autocert
  would serve one (valid now, covering its domain); a missing, expired, not-yet-valid or
  wrong-name entry is a `*servercert.UnobservableError` (control Unknown, CBOM `unknown`, with
  the reason and no log line), never a valid certificate. A name that has only the
  `<domain>+rsa` entry autocert keeps for clients without ECDSA support is the same: Unknown
  with an RSA-only reason, never reported as served, because the ECDSA entry is the one nearly
  every client gets and none exists for them yet. The control judges the leaf expiring first
  (`CachedLeaf`); the CBOM lists every served name (`tls.transport.<listener>.<name>` with
  several names, `tls.transport.<listener>` with one), so a later-expiring name or a name
  with no certificate yet stays visible. A database or decrypt failure stays an error and is
  logged by the readers. A listener rebuilt or failed keeps no reader (`RegisterServed` forgets
  both), and clearing the source (`UseACME(nil)`) clears its readers.
  Why: ADR-126 2.12; #5245 (the control and the CBOM were Unknown for every acme server and
  logged a failure on every read).
  Guard: `internal/acmecert/leaf_test.go` `TestCachedLeaf_ReadsTheCacheOnly`,
  `TestCachedLeaf_FailureIsNotAState`; `leaf_rsa_test.go` `TestCachedLeaf_RSAOnlyEntry`;
  `leaf_multi_test.go` `TestCachedLeaves_OneEntryPerName`; `served_acme_leaf_test.go`
  `TestServedLeaf_ACMEReadsTheLeafReader`; `served_acme_leaves_test.go`
  `TestServedLeaves_ACMEPerName`; `server/wire_transport_certificate_acme_real_test.go`
  `TestTransportCertificate_ACMERealSource`; `server/http/handlers/crypto_inventory_acme_multi_test.go`
  `TestCryptoInventory_ACMEMultiDomainRealSource`. **Not covered**: the RSA entry's own
  certificate is not listed in the CBOM (it is cached only after an RSA-only client connected);
  the cached key is not compared with the certificate (a mixed entry does not decrypt: entries
  are sealed with their name as associated data); a live Let's Encrypt or step-ca run (pending
  e2e VM).
