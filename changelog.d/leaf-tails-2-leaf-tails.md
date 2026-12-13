### Fixed

- The crypto inventory no longer reports a certificate signed under an unrecognised OID as using a signature algorithm named "0" (what Go prints for `x509.UnknownSignatureAlgorithm`). The signature algorithm is now empty, so the CBOM omits `signatureAlgorithmRef` instead of pointing it at a bogus algorithm component, and the asset note says "signature algorithm not recognised" instead of "signed with 0" (#5314).
