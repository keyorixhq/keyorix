// Package localca is the pure core of the built-in private CA of ADR-126
// (docs/adr-126-tls-bootstrap.md, section 2.3): certificate templates, name
// constraints, verification helpers and the root-key export format.
//
// It does no file or database I/O, opens no sockets, reads no configuration and
// logs nothing. The only ambient inputs are crypto/rand and a clock the caller
// passes in, so every rule is tested with injected instants.
//
// Shape (ADR-126 2.3): an ECDSA P-256 root (IsCA, MaxPathLen 1) signs one
// intermediate "issuer" (MaxPathLen 0); the issuer signs short-lived leaves.
// Root and issuer carry the same critical name constraints: exactly the
// configured names plus the loopback names. Leaves carry no CRL distribution
// point and no AIA/OCSP URL.
//
// Key handling: no exported function returns a private key in the clear. The
// root key leaves only as a passphrase-encrypted blob (ExportRootKey) or is
// zeroed (SignIssuerAndZero); the issuer key leaves only through a caller
// supplied Sealer (Issuer.Seal); the leaf key exists only inside the
// tls.Certificate that Leaf.TLSCertificate hands to a listener.
//
// Errors are *Error values with a Problem code and a plain-words Detail, so the
// later diagnose code maps them without parsing text.
package localca
